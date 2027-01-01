#!/usr/bin/env python3
"""Derive dated intervention history and segmented cohort comparisons (item 3.8).

Implements mv2sa/.github#61 item 3.8:
- Derives a dated intervention history automatically (no manual diary) from:
  1. Policy snapshots (`scripts/inventory-rules.py` output or compatible snapshots)
  2. Workflow pin / prompt / severity / routing revision records
  3. Toolkit version observations
  4. Platform evidence (`scripts/delivery-baseline.py` v1 or `scripts/review-evidence.py`
     normalized route/failure records)
- Attributes routing, model, effort, prompt, severity, review-policy, workflow-pin,
  and toolkit-version changes to affected repositories and cohorts.
- Flags observable outages, quotas, fallbacks, and uncertain intervals (including
  missing/malformed telemetry, unexpected snapshot unknowns, repository disappearances,
  and leading/interior/trailing snapshot gaps).
- Segments observation windows at mid-window interventions and computes cohort
  comparisons while strictly separating operational failures from reviewer quality
  and separating clean execution counts from evaluated quality denominators.

Strictly read-only and offline: never calls GitHub, never mutates settings or
policy, never emits raw PR/comment/prompt text, local paths, tokens, or session IDs.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timedelta
from itertools import groupby, pairwise
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import re
import sys
from typing import Any


def _load_sibling(module_name: str, filename: str):
    script_path = Path(__file__).resolve().parent / filename
    spec = importlib.util.spec_from_file_location(module_name, script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load sibling module {filename}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


OP = _load_sibling("_mv2sa_observation_protocol_for_history", "observation-protocol.py")
RP = OP.RP
DR = OP.DR
INV = OP.INV

SCHEMA_VERSION = 1
HISTORY_KIND = "intervention_history"
POLICY_COVERAGE_VERSION = 6
UNKNOWN = "unknown"
DEFAULT_MAX_GAP_HOURS = 168  # 7 days

CHANGE_CATEGORIES = frozenset(
    {
        "routing",
        "model",
        "effort",
        "prompt",
        "severity",
        "review_policy",
        "workflow_pin",
        "toolkit_version",
    }
)

INCIDENT_KINDS = frozenset({"outage", "quota", "fallback", "uncertain"})
INTERVENTION_SOURCES = frozenset({"policy_snapshot", "workflow_pin", "toolkit_version", "platform_evidence"})

QUOTA_CATEGORIES = frozenset({"quota", "copilot_unable", "unable_to_review", "budget_exhausted"})
OUTAGE_CATEGORIES = frozenset(
    {
        "outage",
        "rate-limit",
        "http-429",
        "http-5xx",
        "runner-timeout",
        "timeout",
        "auth",
        "model-route",
        "model-not-found",
        "context-limit",
        "infra_failure",
    }
)
UNCERTAIN_ROUTE_STATUSES = frozenset({"absent", "malformed", "unbound", "head_mismatch", "conflict", UNKNOWN})
EXPECTED_UNKNOWN_FIELDS = frozenset({
    ("copilot", "account_allowance"),
    ("workflows", "actions_permissions", "pull_request_target_event_policy"),
})
ROUTING_FIELDS = ("routing", "model", "effort", "prompt_digest", "severity_policy")
MATERIAL_POLICY_FIELDS = {
    "required_checks", "checks", "contexts", "strict_policy", "enabled", "protected", "mode", "effective_mode", "status",
    "requires_review_gate", "requires_pr_provenance", "caller_interface", "with",
}
REVIEW_WORKFLOWS = {"pr-review.yml", "central-pr-review.yml"}

SAFE_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:+-]{0,79}$")
SAFE_DIGEST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$")
WORKFLOW_NAME_RE = re.compile(r"^\.?[A-Za-z0-9][A-Za-z0-9_./-]{0,120}$")


class HistoryError(ValueError):
    """Raised when intervention history input or artifact violates the strict contract."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _canonical_digest(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:12]


def _sanitize_stderr(text: str) -> str:
    cleaned = INV.sanitize_detail(text) or "invalid intervention history input"
    return OP.SESSION_LEAK_RE.sub("<redacted-session>", cleaned)


def _read_json(path: str, label: str) -> Any:
    raw_text = DR._read_input_text(path)
    try:
        return DR._decode_json_no_duplicates(raw_text, label=label)
    except DR.DuplicateKeyError as exc:
        raise HistoryError(f"{label} contains a duplicate JSON key") from exc
    except Exception as exc:
        raise HistoryError(f"{label} is not valid JSON") from exc


def _read_list_or_jsonl(path: str, label: str, envelope_key: str) -> list[dict[str, Any]]:
    raw_text = DR._read_input_text(path)
    stripped = raw_text.strip()
    if not stripped:
        return []
    if stripped[0] in "[{":
        try:
            data = DR._decode_json_no_duplicates(stripped, label=label)
        except DR.DuplicateKeyError as exc:
            raise HistoryError(f"{label} contains a duplicate JSON key") from exc
        except Exception:
            data = None
        if data is not None:
            if isinstance(data, list):
                items = data
            elif isinstance(data, dict):
                if envelope_key in data:
                    if not isinstance(data[envelope_key], list):
                        raise HistoryError(f"{label}.{envelope_key} must be a JSON array")
                    items = data[envelope_key]
                else:
                    items = [data]
            else:
                raise HistoryError(f"{label} must be a JSON array, object, or JSONL")
            for idx, item in enumerate(items):
                if not isinstance(item, dict):
                    raise HistoryError(f"{label}[{idx}] must be a JSON object")
            return items
    items = []
    for line_no, line in enumerate(raw_text.splitlines(), start=1):
        entry = line.strip()
        if not entry:
            continue
        try:
            obj = DR._decode_json_no_duplicates(entry, label=f"{label}:{line_no}")
        except DR.DuplicateKeyError as exc:
            raise HistoryError(f"{label}:{line_no} contains a duplicate JSON key") from exc
        except Exception as exc:
            raise HistoryError(f"{label}:{line_no} is not valid JSON") from exc
        if not isinstance(obj, dict):
            raise HistoryError(f"{label}:{line_no} must be a JSON object")
        items.append(obj)
    return items


def _require_dict(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise HistoryError(f"{path} must be a JSON object")
    return value


def _require_str(value: Any, path: str, *, max_len: int = 200) -> str:
    try:
        return OP._require_str(value, path, max_len=max_len)
    except OP.ProtocolError as exc:
        raise HistoryError(str(exc)) from exc


def _require_printable_allow_empty(value: Any, path: str, *, max_len: int = 200) -> str:
    """Validate a config string that may legitimately be empty (e.g. default target-repo '')."""
    if (
        not isinstance(value, str)
        or len(value) > max_len
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        raise HistoryError(f"{path} must be a printable string")
    if value and OP._has_privacy_leak(value):
        raise HistoryError(f"{path} contains sensitive token, path, or session identifier")
    return value


def _require_repo_or_wildcard(value: Any, path: str) -> str:
    text = _require_str(value, path, max_len=120)
    if text == "*":
        return "*"
    try:
        return OP._require_repo_slug(text, path)
    except OP.ProtocolError as exc:
        raise HistoryError(str(exc)) from exc


def _parse_utc(value: Any, path: str) -> datetime:
    try:
        return OP._parse_utc_ts(value, path)
    except OP.ProtocolError as exc:
        raise HistoryError(str(exc)) from exc


def _fmt_utc(dt: datetime) -> str:
    return OP._fmt_utc_ts(dt)


def _sanitize_value(value: Any, path: str, *, depth: int = 0) -> Any:
    """Recursively validate and sanitize structured before/after config values."""
    if depth > 8:
        raise HistoryError(f"{path} exceeds maximum nesting depth")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        if not math.isfinite(value):
            raise HistoryError(f"{path} must be finite")
        return value
    if isinstance(value, str):
        return _require_printable_allow_empty(value, path, max_len=200)
    if isinstance(value, list):
        return [_sanitize_value(item, f"{path}[{i}]", depth=depth + 1) for i, item in enumerate(value)]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in sorted(value.items()):
            key = _require_str(k, f"{path}.<key>", max_len=80)
            out[key] = _sanitize_value(v, f"{path}.{key}", depth=depth + 1)
        return out
    raise HistoryError(f"{path} has unsupported value type")


def _contains_unknown(value: Any, path: tuple[str, ...]) -> bool:
    """Keep the inventory's expected omissions tied to their specific fields."""
    if value == UNKNOWN:
        return True
    if value is None:
        reviewer_pin = len(path) > 1 and path[0] in ("workflow_pins", "pins") and is_reviewer_workflow(path[1])
        return (len(path) == 1 or path[0] in ("review_policy", "reviewer_inputs") or path[-1] in MATERIAL_POLICY_FIELDS
                or reviewer_pin or any(component in ROUTING_FIELDS for component in path))
    if isinstance(value, list):
        return any(item is None or _contains_unknown(item, (*path, str(index))) for index, item in enumerate(value))
    if isinstance(value, dict):
        if value.get("complete") is False:
            return True
        if value.get("status") == UNKNOWN:
            return path not in EXPECTED_UNKNOWN_FIELDS or value != {"status": UNKNOWN, "reason": "not_exposed_by_api"}
        if path[0] == "reviewer_inputs" and value.get("kind") in ("complex", "redacted_literal"):
            return True
        if len(path) == 3 and path[:2] == ("workflows", "reusable_callers") and is_reviewer_workflow(value.get("target_workflow")):
            if value.get("job_disabled") is True:
                return False
            local = (value.get("ref_kind") == "local"
                     and value.get("uses") == f"./.github/workflows/{value['target_workflow']}")
            if value.get("ref") is None and not local:
                return True
            interface = value.get("caller_interface")
            inputs = interface.get("with") if isinstance(interface, dict) else None
            if not isinstance(inputs, dict) or _contains_unknown(inputs, ("reviewer_inputs",)):
                return True
        return any(_contains_unknown(item, (*path, key)) for key, item in value.items())
    return False


def _has_unexpected_unknown_entries(entries: list[Any], path: str) -> bool:
    for idx, item in enumerate(entries):
        if isinstance(item, dict):
            field = item.get("field")
            if (isinstance(field, str) and tuple(field.split(".")) in EXPECTED_UNKNOWN_FIELDS
                    and item.get("reason") == "not_exposed_by_api"):
                continue
            return True
        if isinstance(item, str):
            _require_str(item, f"{path}[{idx}]", max_len=200)
            return True
        raise HistoryError(f"{path}[{idx}] must be a JSON object or string")
    return False


def _normalize_cohort_list(raw: Any, path: str) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise HistoryError(f"{path} must be a JSON array")
    seen: set[str] = set()
    out: list[str] = []
    for idx, item in enumerate(raw):
        token = _require_str(item, f"{path}[{idx}]", max_len=100)
        if token not in seen:
            seen.add(token)
            out.append(token)
    out.sort()
    return out


def _normalize_repo_list(raw: Any, path: str, *, allow_empty: bool = False) -> list[str]:
    if not isinstance(raw, list):
        raise HistoryError(f"{path} must be a JSON array")
    if not allow_empty and len(raw) == 0:
        raise HistoryError(f"{path} must be a non-empty JSON array")
    seen: set[str] = set()
    out: list[str] = []
    for idx, item in enumerate(raw):
        slug = _require_repo_or_wildcard(item, f"{path}[{idx}]")
        low = slug.lower()
        if low not in seen:
            seen.add(low)
            out.append(slug)
    out.sort()
    return out


def _extract_affected_repos(obj: dict[str, Any], path: str) -> list[str]:
    if "affected_repositories" in obj:
        return _normalize_repo_list(obj["affected_repositories"], f"{path}.affected_repositories")
    if "repo" in obj:
        return [_require_repo_or_wildcard(obj["repo"], f"{path}.repo")]
    return ["*"]


def is_reviewer_workflow(name: Any) -> bool:
    return isinstance(name, str) and name.rsplit("/", 1)[-1] in REVIEW_WORKFLOWS


def reviewer_pins(pins: dict[str, Any]) -> dict[str, Any]:
    """Project reviewer implementations and configured callers, not unrelated workflow drift."""
    relevant = {}
    for field in ("workflow_pins", "pins"):
        mapping = pins.get(field)
        if isinstance(mapping, dict):
            relevant.update({f"{field}:{key}": value for key, value in mapping.items() if is_reviewer_workflow(key)})
    inventory = pins.get("workflows")
    callers = inventory.get("reusable_callers", []) if isinstance(inventory, dict) else []
    if isinstance(callers, list):
        keys = ("caller_file", "job", "target_workflow", "uses", "ref", "ref_kind", "caller_interface")
        refs = [{key: row.get(key) for key in keys}
                for row in callers if isinstance(row, dict) and row.get("job_disabled") is not True
                and is_reviewer_workflow(row.get("target_workflow"))]
        if refs:
            relevant["reusable_callers"] = sorted(refs, key=lambda row: json.dumps(row, sort_keys=True))
    return relevant


def _parse_succeeded_model_str(spec: str) -> tuple[str, str, str]:
    """Parse flattened 'provider/model#effort' or 'provider/model' strings."""
    effort = UNKNOWN
    main = spec
    if "#" in main:
        main, eff_part = main.rsplit("#", 1)
        if eff_part:
            effort = eff_part
    if "/" in main:
        prov, mod = main.split("/", 1)
        return (prov or UNKNOWN), (mod or UNKNOWN), effort
    return UNKNOWN, (main or UNKNOWN), effort


def _rate(num: int, den: int) -> float | None:
    if den <= 0:
        return None
    return round(num / den, 4)


def _percentile(sorted_vals: list[int], pct: float) -> float | None:
    return OP._percentile(sorted_vals, pct)


def _extract_policy_snapshot_repos(
    snap_raw: Any, idx: int
) -> tuple[datetime, dict[str, dict[str, Any]], list[str]]:
    """Normalize a dated policy snapshot (inventory-rules.py or lightweight format)."""
    snap = _require_dict(snap_raw, f"policy_snapshots[{idx}]")
    ts_raw = snap.get("generated_at") or snap.get("observed_at") or snap.get("timestamp_utc")
    if ts_raw is None:
        raise HistoryError(f"policy_snapshots[{idx}] is missing generated_at/timestamp_utc")
    ts = _parse_utc(ts_raw, f"policy_snapshots[{idx}].timestamp_utc")

    repos_raw = snap.get("repositories")
    if repos_raw is None:
        raise HistoryError(f"policy_snapshots[{idx}].repositories is required")

    missing_fields: list[str] = []
    disc_unknowns = snap.get("discovery_unknowns")
    if disc_unknowns is not None:
        if not isinstance(disc_unknowns, list):
            raise HistoryError(f"policy_snapshots[{idx}].discovery_unknowns must be a JSON array")
        if _has_unexpected_unknown_entries(disc_unknowns, f"policy_snapshots[{idx}].discovery_unknowns"):
            missing_fields.append("*:discovery_unknowns")

    repo_states: dict[str, dict[str, Any]] = {}

    if isinstance(repos_raw, list):
        pairs = []
        for r_idx, entry in enumerate(repos_raw):
            obj = _require_dict(entry, f"policy_snapshots[{idx}].repositories[{r_idx}]")
            slug = _require_repo_or_wildcard(
                obj.get("repo") or obj.get("slug"),
                f"policy_snapshots[{idx}].repositories[{r_idx}].repo",
            )
            pairs.append((slug, obj))
    elif isinstance(repos_raw, dict):
        pairs = []
        for k, v in repos_raw.items():
            slug = _require_repo_or_wildcard(k, f"policy_snapshots[{idx}].repositories.<key>")
            obj = _require_dict(v, f"policy_snapshots[{idx}].repositories.<entry>")
            pairs.append((slug, obj))
    else:
        raise HistoryError(f"policy_snapshots[{idx}].repositories must be a JSON array or object")

    for slug, obj in pairs:
        low = slug.lower()
        if low in repo_states:
            raise HistoryError("Policy snapshot contains duplicate repository names")
        review_policy: dict[str, Any] = {}
        workflow_pins: dict[str, Any] = {}
        routing_cfg: dict[str, Any] = {}

        for key in (
            "branch_rules",
            "branch_protection",
            "protection",
            "required_checks",
            "checks",
            "copilot",
            "provenance",
            "reviewers",
            "review_policy",
            "category",
        ):
            if key in obj:
                val = _sanitize_value(obj[key], f"policy_snapshots[{idx}].{key}")
                review_policy[key] = val
                if _contains_unknown(val, (key,)):
                    missing_fields.append(f"{slug}:{key}")

        for pin_key in ("workflow_pins", "pins", "workflows"):
            if pin_key in obj:
                val = _sanitize_value(obj[pin_key], f"policy_snapshots[{idx}].{pin_key}")
                workflow_pins[pin_key] = val
                if _contains_unknown(val, (pin_key,)):
                    missing_fields.append(f"{slug}:{pin_key}")

        repo_unknowns = obj.get("unknowns")
        if repo_unknowns is not None:
            if not isinstance(repo_unknowns, list):
                raise HistoryError(f"policy_snapshots[{idx}].repositories.unknowns must be a JSON array")
            if _has_unexpected_unknown_entries(repo_unknowns, f"policy_snapshots[{idx}].repositories.unknowns"):
                missing_fields.append(f"{slug}:unknowns")

        for r_key in ROUTING_FIELDS:
            if r_key in obj:
                value = _sanitize_value(obj[r_key], f"policy_snapshots[{idx}].{r_key}")
                routing_cfg[r_key] = value
                if _contains_unknown(value, (r_key,)):
                    missing_fields.append(f"{slug}:{r_key}")

        cohorts = _normalize_cohort_list(obj.get("affected_cohorts"), f"policy_snapshots[{idx}].affected_cohorts")
        if not cohorts and isinstance(obj.get("category"), str) and obj["category"]:
            cohorts = [f"policy:{obj['category']}"]

        repo_states[low] = {
            "slug": slug,
            "review_policy": review_policy,
            "workflow_pins": workflow_pins,
            "routing_cfg": routing_cfg,
            "cohorts": cohorts,
        }

    return ts, repo_states, sorted(set(missing_fields))


def _derive_policy_snapshot_interventions(
    snapshots: list[dict[str, Any]],
    *,
    max_gap_hours: int,
    window_start_dt: datetime | None = None,
    window_end_dt: datetime | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int, dict[str, list[dict[str, str]]]]:
    """Diff chronological policy snapshots while retaining last-known per-repo state.

    Also returns the in-window snapshot count and bounded policy coverage.
    """
    parsed = [_extract_policy_snapshot_repos(s, i) for i, s in enumerate(snapshots)]
    parsed.sort(key=lambda item: item[0])

    interventions: list[dict[str, Any]] = []
    uncertain: list[dict[str, Any]] = []
    in_window_count = 0
    policy_samples: dict[str, dict[datetime, str | None]] = {}

    prev_ts: datetime | None = None
    last_known_repos: dict[str, dict[str, Any]] = {}

    # Per-repository observation timestamps for true per-repo gap detection
    obs_ts_by_repo: dict[str, list[datetime]] = {}
    slug_by_low: dict[str, str] = {}

    for ts, snapshots_at_time in groupby(parsed, key=lambda row: row[0]):
        # A timestamp supplies one observation. Missing discovery or conflicting
        # repository records at that time cannot depend on input ordering.
        repo_states = {}
        missing_fields = set()
        duplicates = set()
        for _, observed_repos, missing in snapshots_at_time:
            for slug, state in observed_repos.items():
                previous = repo_states.get(slug)
                if previous is None:
                    repo_states[slug] = state
                elif json.dumps(dict(previous, slug=slug), sort_keys=True) != json.dumps(dict(state, slug=slug), sort_keys=True):
                    duplicates.add(slug)
                elif state["slug"] < previous["slug"]:
                    repo_states[slug] = state
            missing_fields.update(missing)
        for slug in duplicates:
            del repo_states[slug]
            missing_fields.add(f"{slug}:duplicate_policy_observation")

        if window_start_dt is not None and window_end_dt is not None:
            in_window_count += int(window_start_dt <= ts < window_end_dt)
            missing_repos = {field.split(":", 1)[0].lower() for field in missing_fields}
            disappeared = last_known_repos.keys() - repo_states.keys()
            affected = repo_states.keys() | disappeared
            for slug in affected - {"*"}:
                state = repo_states.get(slug, {})
                policy = {key: value for key, value in state.get("review_policy", {}).items() if key != "category"}
                usable = bool(policy) and "*" not in missing_repos and slug not in missing_repos
                policy_samples.setdefault(slug, {})[ts] = (
                    json.dumps([policy, state["routing_cfg"], reviewer_pins(state["workflow_pins"])], sort_keys=True)
                    if usable else None
                )

        if missing_fields:
            uncertain.append(
                {
                    "kind": "uncertain",
                    "reason": "missing_policy_telemetry",
                    "start_utc": _fmt_utc(ts),
                    "end_utc": _fmt_utc(ts),
                    "source": "policy_snapshot",
                    "affected_repositories": sorted({mf.split(":", 1)[0] for mf in missing_fields}),
                    "detail": f"Policy snapshot contains unknown/inaccessible fields ({len(missing_fields)}).",
                }
            )

        if prev_ts is not None:
            # Flag previously observed repositories missing from this snapshot (while retaining their last-known state)
            disappeared = sorted(set(last_known_repos) - set(repo_states))
            if disappeared:
                uncertain.append(
                    {
                        "kind": "uncertain",
                        "reason": "missing_repository_observation",
                        "start_utc": _fmt_utc(ts),
                        "end_utc": _fmt_utc(ts),
                        "source": "policy_snapshot",
                        "affected_repositories": sorted(last_known_repos[k]["slug"] for k in disappeared),
                        "detail": f"{len(disappeared)} previously observed repository(ies) missing from policy snapshot.",
                    }
                )

            for low, after in sorted(repo_states.items()):
                before = last_known_repos.get(low)
                if before is None:
                    continue
                slug = after["slug"]
                changed_cats: list[str] = []
                diff_before: dict[str, Any] = {}
                diff_after: dict[str, Any] = {}

                if before["review_policy"] != after["review_policy"]:
                    changed_cats.append("review_policy")
                    diff_before["review_policy"] = before["review_policy"]
                    diff_after["review_policy"] = after["review_policy"]
                if before["workflow_pins"] != after["workflow_pins"]:
                    changed_cats.append("workflow_pin")
                    diff_before["workflow_pins"] = before["workflow_pins"]
                    diff_after["workflow_pins"] = after["workflow_pins"]

                for field, cat in (
                    ("routing", "routing"),
                    ("model", "model"),
                    ("effort", "effort"),
                    ("prompt_digest", "prompt"),
                    ("severity_policy", "severity"),
                ):
                    b_val = before["routing_cfg"].get(field)
                    a_val = after["routing_cfg"].get(field)
                    if b_val != a_val:
                        changed_cats.append(cat)
                        diff_before[field] = b_val
                        diff_after[field] = a_val

                if changed_cats:
                    cohorts = sorted(set(before["cohorts"]) | set(after["cohorts"])) or [f"repo:{slug}"]
                    entry = {
                        "timestamp_utc": _fmt_utc(ts),
                        "source": "policy_snapshot",
                        "change_categories": sorted(set(changed_cats)),
                        "affected_repositories": [slug],
                        "affected_cohorts": cohorts,
                        "before": diff_before,
                        "after": diff_after,
                    }
                    entry["intervention_id"] = _canonical_digest(entry)
                    interventions.append(entry)

        prev_ts = ts
        for low, state in repo_states.items():
            last_known_repos[low] = state
            slug_by_low[low] = state["slug"]
            obs_ts_by_repo.setdefault(low, []).append(ts)

    # Compute per-repository telemetry gaps (interior, leading, trailing), clipped to [window_start_dt, window_end_dt)
    seen_gaps: set[tuple[str, str, str]] = set()

    def _emit_gap(gap_s: datetime, gap_e: datetime, slug: str, label: str) -> None:
        if window_start_dt is not None and window_end_dt is not None:
            gap_s = max(gap_s, window_start_dt)
            gap_e = min(gap_e, window_end_dt)
        if gap_e <= gap_s:
            return
        s_str, e_str = _fmt_utc(gap_s), _fmt_utc(gap_e)
        gkey = (s_str, e_str, slug.lower())
        if gkey in seen_gaps:
            return
        seen_gaps.add(gkey)
        uncertain.append(
            {
                "kind": "uncertain",
                "reason": "telemetry_gap",
                "start_utc": s_str,
                "end_utc": e_str,
                "source": "policy_snapshot",
                "affected_repositories": [slug],
                "detail": f"{label} policy snapshot gap exceeds max_gap_hours ({max_gap_hours}h).",
            }
        )

    for low, ts_list in sorted(obs_ts_by_repo.items()):
        slug = slug_by_low[low]
        ordered = sorted(set(ts_list))
        for i in range(len(ordered) - 1):
            t0, t1 = ordered[i], ordered[i + 1]
            if (t1 - t0).total_seconds() / 3600.0 > max_gap_hours:
                _emit_gap(t0, t1, slug, "Interior")

        if window_start_dt is not None and window_end_dt is not None:
            in_win = [t for t in ordered if window_start_dt <= t < window_end_dt]
            pre_win = [t for t in ordered if t < window_start_dt]
            if in_win:
                first_in = in_win[0]
                if first_in > window_start_dt:
                    anchor = pre_win[-1] if pre_win else window_start_dt
                    if (first_in - anchor).total_seconds() / 3600.0 > max_gap_hours:
                        _emit_gap(window_start_dt, first_in, slug, "Leading")
                last_in = in_win[-1]
                if (window_end_dt - last_in).total_seconds() / 3600.0 > max_gap_hours:
                    _emit_gap(last_in, window_end_dt, slug, "Trailing")
            elif pre_win:
                last_pre = pre_win[-1]
                if (window_end_dt - last_pre).total_seconds() / 3600.0 > max_gap_hours:
                    _emit_gap(window_start_dt, window_end_dt, slug, "Full-window")

    coverage: dict[str, list[dict[str, str]]] = {}
    if window_start_dt is not None and window_end_dt is not None:
        for repo, samples in sorted(policy_samples.items()):
            points = sorted(samples)
            known_points = [point for point in points if samples[point] is not None]
            # A change is first observed at the new sample. The preceding
            # trustworthy sample cannot prove coverage up to that observation.
            uncertain_starts = {before for before, after in pairwise(known_points) if samples[before] != samples[after]}
            spans: list[dict[str, str]] = []
            for ts, next_ts in zip(points, points[1:] + [window_end_dt]):
                low = max(ts, window_start_dt)
                # Closing or later observations can bound earlier uncertainty,
                # but cannot extend coverage or enter the observation window.
                high = min(next_ts, ts + timedelta(hours=max_gap_hours), window_end_dt)
                if samples[ts] is None or ts in uncertain_starts or high <= low:
                    continue
                if spans and spans[-1]["end_utc"] == _fmt_utc(low):
                    spans[-1]["end_utc"] = _fmt_utc(high)
                else:
                    spans.append(dict(start_utc=_fmt_utc(low), end_utc=_fmt_utc(high)))
            if spans:
                coverage[repo] = spans
    return interventions, uncertain, in_window_count, coverage


def _diff_scoped_revisions(
    normalized: list[dict[str, Any]],
    *,
    source: str,
    field_to_cat: tuple[tuple[str, str], ...],
    default_cohort_fn,
    scope_prefix_fn,
    extra_entry_fields_fn,
) -> list[dict[str, Any]]:
    """Diff chronological config revisions per concrete deployment scope without cross-repo leakage."""
    interventions: list[dict[str, Any]] = []
    last_by_scope: dict[tuple[str, str], dict[str, Any]] = {}
    slug_by_scope: dict[tuple[str, str], str] = {}

    for rec in normalized:
        prefix = scope_prefix_fn(rec)
        grouped_diffs: dict[tuple[tuple[str, ...], str, str], dict[str, Any]] = {}

        def _record_diff(prev_rec: dict[str, Any], target_slug: str) -> None:
            changed_cats: list[str] = []
            diff_before: dict[str, Any] = {}
            diff_after: dict[str, Any] = {}
            for field, cat in field_to_cat:
                b_val = prev_rec["state"].get(field)
                a_val = rec["state"].get(field)
                if b_val != a_val:
                    changed_cats.append(cat)
                    diff_before[field] = b_val
                    diff_after[field] = a_val
            if changed_cats:
                cats_tuple = tuple(sorted(set(changed_cats)))
                gkey = (
                    cats_tuple,
                    json.dumps(diff_before, sort_keys=True),
                    json.dumps(diff_after, sort_keys=True),
                )
                grp = grouped_diffs.setdefault(
                    gkey,
                    {
                        "cats": list(cats_tuple),
                        "before": diff_before,
                        "after": diff_after,
                        "repos": set(),
                        "cohorts": set(),
                    },
                )
                grp["repos"].add(target_slug)
                grp["cohorts"].update(prev_rec["cohorts"])
                grp["cohorts"].update(rec["cohorts"])

        for slug in rec["repos"]:
            low = slug.lower()
            if low == "*":
                prev_wild = last_by_scope.get((prefix, "*"))
                if prev_wild is not None:
                    _record_diff(prev_wild, "*")
                # Compare every overridden concrete scope against the incoming global rollout before updating
                known_concrete = [k for k in list(last_by_scope) if k[0] == prefix and k[1] != "*"]
                for ck in known_concrete:
                    prev_c = last_by_scope[ck]
                    if prev_wild is None or prev_c["state"] != prev_wild["state"]:
                        _record_diff(prev_c, slug_by_scope.get(ck, ck[1]))
                    last_by_scope[ck] = rec
                last_by_scope[(prefix, "*")] = rec
            else:
                scope_key = (prefix, low)
                slug_by_scope[scope_key] = slug
                prev = last_by_scope.get(scope_key)
                if prev is None:
                    prev = last_by_scope.get((prefix, "*"))
                if prev is not None:
                    _record_diff(prev, slug)
                last_by_scope[scope_key] = rec

        for grp in grouped_diffs.values():
            cohorts = sorted(grp["cohorts"]) or [default_cohort_fn(rec)]
            entry = {
                "timestamp_utc": _fmt_utc(rec["ts"]),
                "source": source,
                **extra_entry_fields_fn(rec),
                "change_categories": grp["cats"],
                "affected_repositories": sorted(grp["repos"]),
                "affected_cohorts": cohorts,
                "before": grp["before"],
                "after": grp["after"],
            }
            entry["intervention_id"] = _canonical_digest(entry)
            interventions.append(entry)

    return interventions


def _derive_workflow_revision_interventions(
    revisions: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Diff chronological workflow revisions per concrete deployment scope without cross-repo leakage."""
    normalized: list[dict[str, Any]] = []
    for idx, raw in enumerate(revisions):
        obj = _require_dict(raw, f"workflow_revisions[{idx}]")
        ts = _parse_utc(obj.get("timestamp_utc") or obj.get("committed_at"), f"workflow_revisions[{idx}].timestamp_utc")
        workflow = _require_str(obj.get("workflow"), f"workflow_revisions[{idx}].workflow", max_len=120)
        if not WORKFLOW_NAME_RE.fullmatch(workflow) or ".." in workflow:
            raise HistoryError(f"workflow_revisions[{idx}].workflow contains invalid characters")
        repos = _extract_affected_repos(obj, f"workflow_revisions[{idx}]")
        cohorts = _normalize_cohort_list(obj.get("affected_cohorts"), f"workflow_revisions[{idx}].affected_cohorts")

        commit_sha = obj.get("commit_sha") if "commit_sha" in obj else obj.get("workflow_pin")
        if commit_sha is not None:
            commit_sha = _require_str(commit_sha, f"workflow_revisions[{idx}].commit_sha", max_len=80)
            if not SAFE_DIGEST_RE.fullmatch(commit_sha):
                raise HistoryError(f"workflow_revisions[{idx}].commit_sha has invalid format")

        state: dict[str, Any] = {}
        for field in ("commit_sha", "routing", "model", "effort", "prompt_digest", "severity_policy", "review_policy"):
            val = commit_sha if field == "commit_sha" else obj.get(field)
            if val is not None:
                state[field] = _sanitize_value(val, f"workflow_revisions[{idx}].{field}")

        normalized.append({"ts": ts, "workflow": workflow, "repos": repos, "cohorts": cohorts, "state": state})

    normalized.sort(key=lambda item: (item["workflow"], item["ts"]))
    return _diff_scoped_revisions(
        normalized,
        source="workflow_pin",
        field_to_cat=(
            ("commit_sha", "workflow_pin"),
            ("routing", "routing"),
            ("model", "model"),
            ("effort", "effort"),
            ("prompt_digest", "prompt"),
            ("severity_policy", "severity"),
            ("review_policy", "review_policy"),
        ),
        default_cohort_fn=lambda rec: f"workflow:{rec['workflow']}",
        scope_prefix_fn=lambda rec: rec["workflow"],
        extra_entry_fields_fn=lambda rec: {"workflow": rec["workflow"]},
    )


def _derive_toolkit_version_interventions(
    versions: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Diff chronological Toolkit version observations per deployment scope without cross-repo leakage."""
    normalized: list[dict[str, Any]] = []
    for idx, raw in enumerate(versions):
        obj = _require_dict(raw, f"toolkit_versions[{idx}]")
        ts = _parse_utc(obj.get("timestamp_utc") or obj.get("released_at"), f"toolkit_versions[{idx}].timestamp_utc")
        version = _require_str(obj.get("version"), f"toolkit_versions[{idx}].version", max_len=80)
        if not SAFE_VERSION_RE.fullmatch(version):
            raise HistoryError(f"toolkit_versions[{idx}].version has invalid format")
        repos = _extract_affected_repos(obj, f"toolkit_versions[{idx}]")
        cohorts = _normalize_cohort_list(obj.get("affected_cohorts"), f"toolkit_versions[{idx}].affected_cohorts")
        state: dict[str, Any] = {"version": version}
        if obj.get("commit_sha") is not None:
            sha = _require_str(obj["commit_sha"], f"toolkit_versions[{idx}].commit_sha", max_len=80)
            if not SAFE_DIGEST_RE.fullmatch(sha):
                raise HistoryError(f"toolkit_versions[{idx}].commit_sha has invalid format")
            state["commit_sha"] = sha
        for field in ("routing", "model", "effort", "prompt_digest", "severity_policy", "review_policy"):
            if obj.get(field) is not None:
                state[field] = _sanitize_value(obj[field], f"toolkit_versions[{idx}].{field}")
        normalized.append({"ts": ts, "repos": repos, "cohorts": cohorts, "state": state})

    normalized.sort(key=lambda item: item["ts"])
    return _diff_scoped_revisions(
        normalized,
        source="toolkit_version",
        field_to_cat=(
            ("version", "toolkit_version"),
            ("commit_sha", "toolkit_version"),
            ("routing", "routing"),
            ("model", "model"),
            ("effort", "effort"),
            ("prompt_digest", "prompt"),
            ("severity_policy", "severity"),
            ("review_policy", "review_policy"),
        ),
        default_cohort_fn=lambda _rec: "toolkit:all",
        scope_prefix_fn=lambda _rec: "toolkit",
        extra_entry_fields_fn=lambda _rec: {},
    )


def _classify_operational_status(
    *,
    route_status: str | None,
    attempts: list[dict[str, Any]],
    succeeded: dict[str, Any] | None,
    failure_category: str | None,
    http_status: int | None,
    trigger: str | None,
    outcome: str | None,
    fallback_flag: bool | None = None,
    failed_attempts_count: int | None = None,
) -> tuple[str | None, str | None]:
    """Classify observable operational incidents strictly using allowlisted public reason codes."""
    fc = failure_category.lower() if isinstance(failure_category, str) else None
    trig = trigger.lower() if isinstance(trigger, str) else None
    outc = outcome.lower() if isinstance(outcome, str) else None
    rs = route_status.lower() if isinstance(route_status, str) else None

    if rs in UNCERTAIN_ROUTE_STATUSES:
        return "uncertain", f"route_{rs}"

    attempt_failures: list[str] = []
    for att in attempts:
        a_out = str(att.get("outcome") or "").lower()
        a_fc = str(att.get("failure_category") or "").lower() if isinstance(att.get("failure_category"), str) else None
        a_http = att.get("http_status") if _is_int(att.get("http_status")) else None
        if a_out == "failed" or a_fc:
            if a_fc in QUOTA_CATEGORIES:
                attempt_failures.append("quota")
            elif a_fc in OUTAGE_CATEGORIES or (a_http is not None and (a_http == 429 or a_http >= 500)):
                attempt_failures.append("outage")
            else:
                attempt_failures.append("uncertain")

    if trig == "copilot_fallback" or outc == "fallback" or fallback_flag is True:
        return "fallback", "copilot_fallback" if trig == "copilot_fallback" else "route_fallback"
    if len(attempts) > 1 and succeeded is not None and attempt_failures:
        return "fallback", f"fallback_after_{attempt_failures[0]}"
    if failed_attempts_count is not None and failed_attempts_count > 0:
        if succeeded is not None or outc == "succeeded":
            return "fallback", "fallback_after_failed_attempt"
        return "outage", "failed_attempts"

    # Strict allowlist mapping — never echo arbitrary raw failure strings into output
    if fc in QUOTA_CATEGORIES:
        return "quota", fc
    if fc in OUTAGE_CATEGORIES:
        return "outage", fc
    if http_status is not None and (http_status == 429 or http_status >= 500):
        return "outage", f"http_{http_status}"
    if fc == UNKNOWN or outc == UNKNOWN:
        return "uncertain", "unknown_failure_category"

    if attempt_failures and succeeded is None:
        if "quota" in attempt_failures:
            return "quota", "attempt_quota"
        if "outage" in attempt_failures:
            return "outage", "attempt_outage"
        return "uncertain", "attempt_unclassified_failure"

    if outc == "failed" or (fc is not None and fc != ""):
        return "uncertain", "unclassified_failure"

    return None, None


HOSTED_REVIEW_ACTORS = frozenset({"custom", "spell-decomposer[bot]", "github-actions[bot]"})


def _requires_hosted_provenance(container: dict[str, Any], reviewer: str) -> bool:
    """Return True when the record represents a hosted review that requires route provenance."""
    src = container.get("source")
    if isinstance(src, str) and src.lower() == "comment":
        return True
    return reviewer.lower() in HOSTED_REVIEW_ACTORS


def _parse_route_and_model(
    container: dict[str, Any],
    path: str,
    *,
    reviewer: str = UNKNOWN,
    allow_top_level_model_fields: bool = False,
) -> tuple[str | None, list[dict[str, Any]], dict[str, Any] | None, str, str, str, bool | None, int | None]:
    """Extract and validate route status, attempts, succeeded model, fallback, and failed_attempts."""
    route_raw = container.get("route")
    if route_raw is not None and not isinstance(route_raw, dict):
        raise HistoryError(f"{path}.route must be a JSON object")
    route_obj = route_raw or {}
    route_status = route_obj.get("status") if "status" in route_obj else container.get("provenance_status")
    if route_status is not None and not isinstance(route_status, str):
        raise HistoryError(f"{path}.provenance_status must be a string")
    http_val = container.get("http_status")
    is_http_error = _is_int(http_val) and (http_val == 429 or http_val >= 500)
    if route_status is None and (
        route_raw is not None
        or (
            _requires_hosted_provenance(container, reviewer)
            and container.get("failure_category") is None
            and container.get("kind") is None
            and not is_http_error
            and container.get("outcome") != "failed"
        )
    ):
        route_status = "absent"

    attempts_raw = route_obj.get("attempts")
    if attempts_raw is not None and not isinstance(attempts_raw, list):
        raise HistoryError(f"{path}.route.attempts must be a JSON array")
    attempts: list[dict[str, Any]] = []
    for a_idx, att in enumerate(attempts_raw or []):
        if not isinstance(att, dict):
            raise HistoryError(f"{path}.route.attempts[{a_idx}] must be a JSON object")
        attempts.append(att)

    succeeded_raw = route_obj.get("succeeded")
    if succeeded_raw is not None and not isinstance(succeeded_raw, dict):
        raise HistoryError(f"{path}.route.succeeded must be a JSON object")
    succeeded = succeeded_raw

    fallback_flag = route_obj.get("fallback") if "fallback" in route_obj else container.get("fallback")
    if fallback_flag is not None and not isinstance(fallback_flag, bool):
        raise HistoryError(f"{path}.fallback must be a boolean or null")
    failed_attempts = container.get("failed_attempts")
    if failed_attempts is not None and (not _is_int(failed_attempts) or failed_attempts < 0):
        raise HistoryError(f"{path}.failed_attempts must be a non-negative integer or null")

    if isinstance(succeeded, dict):
        provider = _require_str(succeeded["provider"], f"{path}.route.succeeded.provider", max_len=64) if succeeded.get("provider") is not None else UNKNOWN
        model = _require_str(succeeded["model"], f"{path}.route.succeeded.model", max_len=80) if succeeded.get("model") is not None else UNKNOWN
        effort = _require_str(succeeded["effort"], f"{path}.route.succeeded.effort", max_len=32) if succeeded.get("effort") is not None else UNKNOWN
    elif container.get("succeeded_model") is not None:
        sm = _require_str(container["succeeded_model"], f"{path}.succeeded_model", max_len=120)
        provider, model, effort = _parse_succeeded_model_str(sm)
        succeeded = {"provider": provider, "model": model, "effort": effort}
    elif allow_top_level_model_fields:
        provider = _require_str(container["provider"], f"{path}.provider", max_len=64) if container.get("provider") is not None else UNKNOWN
        model = _require_str(container["model"], f"{path}.model", max_len=80) if container.get("model") is not None else UNKNOWN
        effort = _require_str(container["effort"], f"{path}.effort", max_len=32) if container.get("effort") is not None else UNKNOWN
    else:
        provider, model, effort = UNKNOWN, UNKNOWN, UNKNOWN

    return route_status, attempts, succeeded, provider, model, effort, fallback_flag, failed_attempts


def _normalize_platform_evidence(raw_records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize delivery_baseline v1 or review-evidence platform records."""
    events: list[dict[str, Any]] = []
    for idx, raw in enumerate(raw_records):
        obj = _require_dict(raw, f"platform_evidence[{idx}]")

        if obj.get("record_kind") == "delivery_baseline":
            repo_sec = _require_dict(obj.get("repository"), f"platform_evidence[{idx}].repository")
            pr_sec = _require_dict(obj.get("pr"), f"platform_evidence[{idx}].pr")
            rev_ev = _require_dict(obj.get("review_evidence"), f"platform_evidence[{idx}].review_evidence") if obj.get("review_evidence") is not None else {}
            obs = _require_dict(obj.get("observation"), f"platform_evidence[{idx}].observation") if obj.get("observation") is not None else {}

            repo = _require_repo_or_wildcard(repo_sec.get("repo"), f"platform_evidence[{idx}].repository.repo")
            pr_num = pr_sec.get("number")
            if not _is_int(pr_num) or pr_num < 1:
                raise HistoryError(f"platform_evidence[{idx}].pr.number must be a positive integer")
            pr_ts_raw = pr_sec.get("ready_for_review_at") or pr_sec.get("created_at")
            pr_ts = _parse_utc(pr_ts_raw, f"platform_evidence[{idx}].pr.created_at")
            policy_cohort = _require_str(obs.get("policy_cohort") or UNKNOWN, f"platform_evidence[{idx}].policy_cohort", max_len=80)

            obs_exchanges = obs.get("substantive_exchanges")
            if obs_exchanges is not None and (not _is_int(obs_exchanges) or obs_exchanges < 0):
                raise HistoryError(f"platform_evidence[{idx}].observation.substantive_exchanges must be a non-negative integer or null")
            obs_first_clean = obs.get("first_clean_achieved")
            if obs_first_clean is not None and not isinstance(obs_first_clean, bool):
                raise HistoryError(f"platform_evidence[{idx}].observation.first_clean_achieved must be a boolean or null")

            entries = rev_ev.get("entries")
            if entries is not None and not isinstance(entries, list):
                raise HistoryError(f"platform_evidence[{idx}].review_evidence.entries must be a JSON array")
            failures = rev_ev.get("failures")
            if failures is not None and not isinstance(failures, list):
                raise HistoryError(f"platform_evidence[{idx}].review_evidence.failures must be a JSON array")

            emitted_any = False
            pr_entries: list[dict[str, Any]] = []

            for e_idx, entry in enumerate(entries or []):
                if not isinstance(entry, dict):
                    raise HistoryError(f"platform_evidence[{idx}].review_evidence.entries[{e_idx}] must be a JSON object")
                emitted_any = True
                e_ts_raw = entry.get("submitted_at") or entry.get("submitted") or pr_ts_raw
                e_ts = _parse_utc(e_ts_raw, f"platform_evidence[{idx}].review_evidence.entries[{e_idx}].submitted_at")
                reviewer = _require_str(entry.get("actor") or entry.get("reviewer") or UNKNOWN, f"platform_evidence[{idx}].entries[{e_idx}].reviewer", max_len=80)

                (
                    route_status,
                    attempts,
                    succeeded,
                    provider,
                    model,
                    effort,
                    fallback_flag,
                    failed_attempts,
                ) = _parse_route_and_model(entry, f"platform_evidence[{idx}].entries[{e_idx}]", reviewer=reviewer)
                fc_raw = entry.get("failure_category")
                if fc_raw is not None:
                    _require_str(fc_raw, f"platform_evidence[{idx}].entries[{e_idx}].failure_category", max_len=120)

                inc_kind, inc_reason = _classify_operational_status(
                    route_status=route_status,
                    attempts=attempts,
                    succeeded=succeeded,
                    failure_category=fc_raw,
                    http_status=entry.get("http_status") if _is_int(entry.get("http_status")) else None,
                    trigger=entry.get("trigger") if isinstance(entry.get("trigger"), str) else None,
                    outcome=entry.get("outcome") if isinstance(entry.get("outcome"), str) else None,
                    fallback_flag=fallback_flag,
                    failed_attempts_count=failed_attempts,
                )

                entry_exchanges = entry.get("substantive_exchanges")
                if entry_exchanges is not None and (not _is_int(entry_exchanges) or entry_exchanges < 0):
                    raise HistoryError(f"platform_evidence[{idx}].entries[{e_idx}].substantive_exchanges must be a non-negative integer or null")
                entry_clean = entry.get("first_clean_achieved")
                if entry_clean is not None and not isinstance(entry_clean, bool):
                    raise HistoryError(f"platform_evidence[{idx}].entries[{e_idx}].first_clean_achieved must be a boolean or null")

                pr_entries.append(
                    {
                        "ts": e_ts,
                        "repo": repo,
                        "pr_number": pr_num,
                        "reviewer": reviewer,
                        "policy_cohort": policy_cohort,
                        "model_cohort": f"{provider}/{model}#{effort}" if model != UNKNOWN else _require_str(obs.get("model_cohort") or UNKNOWN, "model_cohort", max_len=100),
                        "provider": provider,
                        "model": model,
                        "effort": effort,
                        "incident_kind": inc_kind,
                        "incident_reason": inc_reason,
                        "substantive_exchanges": entry_exchanges,
                        "first_clean_achieved": entry_clean,
                        "pr_level_exchanges": obs_exchanges,
                        "pr_level_first_clean": obs_first_clean,
                    }
                )

            # Only assign shared PR-level observation to an entry if there is a single unambiguous clean reviewer on the PR
            clean_pr_entries = [e for e in pr_entries if e["incident_kind"] is None]
            distinct_clean_reviewers = {e["reviewer"].lower() for e in clean_pr_entries}
            if len(distinct_clean_reviewers) == 1 and len(clean_pr_entries) == 1:
                only = clean_pr_entries[0]
                if only["substantive_exchanges"] is None and only["first_clean_achieved"] is None:
                    only["substantive_exchanges"] = obs_exchanges
                    only["first_clean_achieved"] = obs_first_clean
            events.extend(pr_entries)

            for f_idx, fail in enumerate(failures or []):
                if not isinstance(fail, dict):
                    raise HistoryError(f"platform_evidence[{idx}].review_evidence.failures[{f_idx}] must be a JSON object")
                emitted_any = True
                f_ts_raw = fail.get("submitted_at") or fail.get("submitted") or pr_ts_raw
                f_ts = _parse_utc(f_ts_raw, f"platform_evidence[{idx}].failures[{f_idx}].submitted_at")
                reviewer = _require_str(fail.get("actor") or fail.get("reviewer") or UNKNOWN, f"platform_evidence[{idx}].failures[{f_idx}].reviewer", max_len=80)
                fc_raw = fail.get("failure_category") if fail.get("failure_category") is not None else fail.get("kind")
                if fc_raw is not None:
                    _require_str(fc_raw, f"platform_evidence[{idx}].failures[{f_idx}].kind", max_len=120)
                fc = fc_raw or "unable_to_review"
                inc_kind, inc_reason = _classify_operational_status(
                    route_status=None,
                    attempts=[],
                    succeeded=None,
                    failure_category=fc,
                    http_status=fail.get("http_status") if _is_int(fail.get("http_status")) else None,
                    trigger=None,
                    outcome="failed",
                )
                events.append(
                    {
                        "ts": f_ts,
                        "repo": repo,
                        "pr_number": pr_num,
                        "reviewer": reviewer,
                        "policy_cohort": policy_cohort,
                        "model_cohort": UNKNOWN,
                        "provider": UNKNOWN,
                        "model": UNKNOWN,
                        "effort": UNKNOWN,
                        "incident_kind": inc_kind or "uncertain",
                        "incident_reason": inc_reason or "unclassified_failure",
                        "substantive_exchanges": None,
                        "first_clean_achieved": None,
                        "pr_level_exchanges": None,
                        "pr_level_first_clean": None,
                    }
                )

            if not emitted_any:
                events.append(
                    {
                        "ts": pr_ts,
                        "repo": repo,
                        "pr_number": pr_num,
                        "reviewer": UNKNOWN,
                        "policy_cohort": policy_cohort,
                        "model_cohort": UNKNOWN,
                        "provider": UNKNOWN,
                        "model": UNKNOWN,
                        "effort": UNKNOWN,
                        "incident_kind": "uncertain",
                        "incident_reason": "missing_review_telemetry",
                        "substantive_exchanges": None,
                        "first_clean_achieved": None,
                        "pr_level_exchanges": None,
                        "pr_level_first_clean": None,
                    }
                )
            continue

        # Lightweight / review-evidence platform event record
        ts = _parse_utc(
            obj.get("timestamp_utc") or obj.get("submitted_at") or obj.get("submitted"),
            f"platform_evidence[{idx}].timestamp_utc",
        )
        repo = _require_repo_or_wildcard(obj.get("repo"), f"platform_evidence[{idx}].repo")
        pr_num = obj.get("pr_number")
        if pr_num is not None and (not _is_int(pr_num) or pr_num < 1):
            raise HistoryError(f"platform_evidence[{idx}].pr_number must be a positive integer or null")
        reviewer = _require_str(obj.get("reviewer") or obj.get("actor") or UNKNOWN, f"platform_evidence[{idx}].reviewer", max_len=80)
        policy_cohort = _require_str(obj.get("policy_cohort") or UNKNOWN, f"platform_evidence[{idx}].policy_cohort", max_len=80)

        (
            route_status_raw,
            attempts,
            succeeded,
            provider,
            model,
            effort,
            fallback_flag,
            failed_attempts,
        ) = _parse_route_and_model(obj, f"platform_evidence[{idx}]", reviewer=reviewer, allow_top_level_model_fields=True)

        model_cohort_raw = obj.get("model_cohort")
        if model_cohort_raw is not None:
            model_cohort = _require_str(model_cohort_raw, f"platform_evidence[{idx}].model_cohort", max_len=100)
        elif model != UNKNOWN:
            model_cohort = f"{provider}/{model}#{effort}"
        else:
            model_cohort = UNKNOWN

        fc_raw = obj.get("failure_category") if obj.get("failure_category") is not None else obj.get("kind")
        if fc_raw is not None:
            _require_str(fc_raw, f"platform_evidence[{idx}].failure_category", max_len=120)
        http_raw = obj.get("http_status")
        if http_raw is not None and not _is_int(http_raw):
            raise HistoryError(f"platform_evidence[{idx}].http_status must be an integer")
        trig_raw = obj.get("trigger")
        if trig_raw is not None and not isinstance(trig_raw, str):
            raise HistoryError(f"platform_evidence[{idx}].trigger must be a string")
        out_raw = obj.get("outcome")
        if out_raw is not None and not isinstance(out_raw, str):
            raise HistoryError(f"platform_evidence[{idx}].outcome must be a string")

        exchanges = obj.get("substantive_exchanges")
        if exchanges is not None and (not _is_int(exchanges) or exchanges < 0):
            raise HistoryError(f"platform_evidence[{idx}].substantive_exchanges must be a non-negative integer or null")
        first_clean = obj.get("first_clean_achieved")
        if first_clean is not None and not isinstance(first_clean, bool):
            raise HistoryError(f"platform_evidence[{idx}].first_clean_achieved must be a boolean or null")

        inc_kind, inc_reason = _classify_operational_status(
            route_status=route_status_raw,
            attempts=attempts,
            succeeded=succeeded,
            failure_category=fc_raw,
            http_status=http_raw,
            trigger=trig_raw,
            outcome=out_raw,
            fallback_flag=fallback_flag,
            failed_attempts_count=failed_attempts,
        )
        events.append(
            {
                "ts": ts,
                "repo": repo,
                "pr_number": pr_num,
                "reviewer": reviewer,
                "policy_cohort": policy_cohort,
                "model_cohort": model_cohort,
                "provider": provider,
                "model": model,
                "effort": effort,
                "incident_kind": inc_kind,
                "incident_reason": inc_reason,
                "substantive_exchanges": exchanges,
                "first_clean_achieved": first_clean,
                "pr_level_exchanges": exchanges,
                "pr_level_first_clean": first_clean,
            }
        )

    events.sort(key=lambda e: (e["ts"], e["repo"].lower(), e["pr_number"] or 0, e["reviewer"].lower()))
    return events


def _derive_platform_interventions_and_incidents(
    events: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Derive model/effort/routing shifts and operational incidents from platform evidence."""
    interventions: list[dict[str, Any]] = []
    incidents: list[dict[str, Any]] = []

    last_route_by_cohort: dict[tuple[str, str], dict[str, str]] = {}

    for ev in events:
        if ev["incident_kind"] is not None:
            incidents.append(
                {
                    "kind": ev["incident_kind"],
                    "reason": ev["incident_reason"],
                    "start_utc": _fmt_utc(ev["ts"]),
                    "end_utc": _fmt_utc(ev["ts"]),
                    "source": "platform_evidence",
                    "affected_repositories": [ev["repo"]],
                    "reviewer": ev["reviewer"],
                    "pr_number": ev["pr_number"],
                }
            )
            continue

        if ev["model"] != UNKNOWN:
            key = (ev["repo"].lower(), ev["reviewer"].lower())
            cur = {"provider": ev["provider"], "model": ev["model"], "effort": ev["effort"]}
            prev = last_route_by_cohort.get(key)
            if prev is not None and prev != cur:
                cats: list[str] = []
                if prev["provider"] != cur["provider"]:
                    cats.append("routing")
                if prev["model"] != cur["model"]:
                    cats.append("model")
                if prev["effort"] != cur["effort"]:
                    cats.append("effort")
                entry = {
                    "timestamp_utc": _fmt_utc(ev["ts"]),
                    "source": "platform_evidence",
                    "change_categories": sorted(set(cats)),
                    "affected_repositories": [ev["repo"]],
                    "affected_cohorts": sorted({f"reviewer:{ev['reviewer']}", f"policy:{ev['policy_cohort']}"}),
                    "before": prev,
                    "after": cur,
                }
                entry["intervention_id"] = _canonical_digest(entry)
                interventions.append(entry)
            last_route_by_cohort[key] = cur

    return interventions, incidents


def _interval_overlaps_segment(ui_s: datetime, ui_e: datetime, seg_s: datetime, seg_e: datetime) -> bool:
    """Half-open overlap check: point-in-time uses [seg_s, seg_e); spans use ui_s < seg_e and ui_e > seg_s."""
    if ui_s == ui_e:
        return seg_s <= ui_s < seg_e
    return ui_s < seg_e and ui_e > seg_s


def _summarize_segment_events(
    events: list[dict[str, Any]],
    *,
    cross_regime_prs: set[tuple[str, int]] | None = None,
) -> dict[str, Any]:
    """Summarize reviewer quality strictly separately from operational incidents.

    Separates clean execution counts from metric-specific evaluated quality denominators
    so missing outcomes or missing exchange counts stay incomplete rather than depressing rates.
    Excludes shared PR outcomes that span multiple configuration regimes.
    """
    cross_prs = cross_regime_prs or set()
    quality_events = [e for e in events if e["incident_kind"] is None]
    incident_events = [e for e in events if e["incident_kind"] is not None]

    # PR-level quality aggregation (each PR counted once when pr_number is present)
    pr_outcomes: dict[tuple[str, int], tuple[bool | None, int | None]] = {}
    anon_outcomes: list[tuple[bool | None, int | None]] = []
    cross_regime_excluded = 0
    seen_cross: set[tuple[str, int]] = set()
    for e in quality_events:
        if e["pr_number"] is not None:
            pk = (e["repo"].lower(), e["pr_number"])
            if pk in cross_prs:
                # Suppress shared PR-level fallback independently for each metric on cross-regime PRs
                fc = e["first_clean_achieved"]
                ex = e["substantive_exchanges"]
                if fc is None:
                    if pk not in seen_cross:
                        seen_cross.add(pk)
                        cross_regime_excluded += 1
                    continue
            else:
                fc = e["first_clean_achieved"] if e["first_clean_achieved"] is not None else e["pr_level_first_clean"]
                ex = e["substantive_exchanges"] if e["substantive_exchanges"] is not None else e["pr_level_exchanges"]
            if pk not in pr_outcomes or (pr_outcomes[pk][0] is None and fc is not None):
                pr_outcomes[pk] = (fc, ex)
        else:
            fc = e["first_clean_achieved"] if e["first_clean_achieved"] is not None else e["pr_level_first_clean"]
            ex = e["substantive_exchanges"] if e["substantive_exchanges"] is not None else e["pr_level_exchanges"]
            anon_outcomes.append((fc, ex))

    all_outcomes = list(pr_outcomes.values()) + anon_outcomes
    evaluated_eventual = [(fc, ex) for fc, ex in all_outcomes if fc is not None]
    evaluated_first_pass = [(fc, ex) for fc, ex in evaluated_eventual if (fc is False) or (ex is not None)]
    missing_outcome_count = len(all_outcomes) - len(evaluated_eventual)

    clean_exchanges = sorted(ex for fc, ex in evaluated_eventual if fc is True and ex is not None)
    first_pass_clean = sum(1 for fc, ex in evaluated_first_pass if fc is True and ex == 0)
    eventual_clean = sum(1 for fc, _ in evaluated_eventual if fc is True)

    inc_by_kind = Counter(e["incident_kind"] for e in incident_events)

    by_cohort: dict[str, dict[str, Any]] = {}
    cohort_groups: dict[str, list[dict[str, Any]]] = {}
    for e in events:
        ckey = f"{e['policy_cohort']}|{e['model_cohort']}|{e['reviewer']}"
        cohort_groups.setdefault(ckey, []).append(e)

    for ckey in sorted(cohort_groups):
        grp = cohort_groups[ckey]
        q_grp = [e for e in grp if e["incident_kind"] is None]
        i_grp = [e for e in grp if e["incident_kind"] is not None]
        q_eval = [e for e in q_grp if e["first_clean_achieved"] is not None]
        q_fp_eval = [e for e in q_eval if (e["first_clean_achieved"] is False) or (e["substantive_exchanges"] is not None)]
        q_vals = sorted(
            e["substantive_exchanges"]
            for e in q_eval
            if e["first_clean_achieved"] is True and e["substantive_exchanges"] is not None
        )
        c_fp_clean = sum(1 for e in q_fp_eval if e["first_clean_achieved"] is True and e["substantive_exchanges"] == 0)
        c_ev_clean = sum(1 for e in q_eval if e["first_clean_achieved"] is True)
        by_cohort[ckey] = {
            "total_observations": len(grp),
            "reviewer_quality": {
                "clean_executions": len(q_grp),
                "evaluated_denominator": len(q_eval),
                "evaluated_first_pass_denominator": len(q_fp_eval),
                "missing_outcome_count": len(q_grp) - len(q_eval),
                "evaluated_clean_denominator": len(q_vals),
                "first_pass_clean_count": c_fp_clean,
                "first_pass_clean_rate": _rate(c_fp_clean, len(q_fp_eval)),
                "eventual_clean_count": c_ev_clean,
                "eventual_clean_rate": _rate(c_ev_clean, len(q_eval)),
                "median_exchanges": _percentile(q_vals, 0.50),
                "p90_exchanges": _percentile(q_vals, 0.90),
            },
            "operational_incidents": {
                "total": len(i_grp),
                "by_kind": dict(sorted(Counter(e["incident_kind"] for e in i_grp).items())),
            },
        }

    return {
        "total_observations": len(events),
        "reviewer_quality": {
            "clean_executions": len(quality_events),
            "evaluated_denominator": len(evaluated_eventual),
            "evaluated_first_pass_denominator": len(evaluated_first_pass),
            "missing_outcome_count": missing_outcome_count,
            "cross_regime_excluded_count": cross_regime_excluded,
            "evaluated_clean_denominator": len(clean_exchanges),
            "first_pass_clean_count": first_pass_clean,
            "first_pass_clean_rate": _rate(first_pass_clean, len(evaluated_first_pass)),
            "eventual_clean_count": eventual_clean,
            "eventual_clean_rate": _rate(eventual_clean, len(evaluated_eventual)),
            "median_exchanges": _percentile(clean_exchanges, 0.50),
            "p90_exchanges": _percentile(clean_exchanges, 0.90),
            "operational_failures_excluded_from_quality": len(incident_events),
        },
        "operational_incidents": {
            "total": len(incident_events),
            "incident_rate": _rate(len(incident_events), len(events)),
            "by_kind": {k: inc_by_kind.get(k, 0) for k in ("outage", "quota", "fallback", "uncertain")},
        },
        "by_cohort": by_cohort,
    }


def build_intervention_history(
    *,
    policy_snapshots: list[dict[str, Any]] | None = None,
    workflow_revisions: list[dict[str, Any]] | None = None,
    toolkit_versions: list[dict[str, Any]] | None = None,
    platform_evidence: list[dict[str, Any]] | None = None,
    window_start_utc: str | None = None,
    window_end_utc: str | None = None,
    max_gap_hours: int = DEFAULT_MAX_GAP_HOURS,
) -> dict[str, Any]:
    """Derive a complete dated intervention history, incident flags, and segmented comparisons."""
    if not _is_int(max_gap_hours) or max_gap_hours < 1:
        raise HistoryError("max_gap_hours must be a positive integer")

    start_dt: datetime | None = None
    end_dt: datetime | None = None
    if (window_start_utc is None) != (window_end_utc is None):
        raise HistoryError("window_start_utc and window_end_utc must either both be provided or both omitted")
    if window_start_utc is not None and window_end_utc is not None:
        start_dt = _parse_utc(window_start_utc, "window_start_utc")
        end_dt = _parse_utc(window_end_utc, "window_end_utc")
        if end_dt <= start_dt:
            raise HistoryError("window_end_utc must be strictly after window_start_utc")

    pol_interventions, pol_uncertain, in_window_snap_count, policy_coverage = _derive_policy_snapshot_interventions(
        policy_snapshots or [],
        max_gap_hours=max_gap_hours,
        window_start_dt=start_dt,
        window_end_dt=end_dt,
    )
    wf_interventions = _derive_workflow_revision_interventions(workflow_revisions or [])
    tk_interventions = _derive_toolkit_version_interventions(toolkit_versions or [])
    plat_events = _normalize_platform_evidence(platform_evidence or [])
    plat_interventions, plat_incidents = _derive_platform_interventions_and_incidents(plat_events)

    all_interventions_map: dict[str, dict[str, Any]] = {}
    for item in pol_interventions + wf_interventions + tk_interventions + plat_interventions:
        all_interventions_map[item["intervention_id"]] = item
    interventions = sorted(
        all_interventions_map.values(),
        key=lambda x: (x["timestamp_utc"], x["source"], x["intervention_id"]),
    )

    in_window_interventions: list[dict[str, Any]] = []
    strictly_mid_window_splitting: list[dict[str, Any]] = []
    for item in interventions:
        splits_window = item["source"] != "platform_evidence"
        item["splits_window"] = splits_window
        ts = _parse_utc(item["timestamp_utc"], "intervention.timestamp_utc")
        if start_dt is not None and end_dt is not None:
            in_win = start_dt <= ts < end_dt
            item["in_window"] = in_win
            if in_win:
                in_window_interventions.append(item)
                if ts > start_dt and splits_window:
                    strictly_mid_window_splitting.append(item)
        else:
            item["in_window"] = None

    telemetry_uncertain: list[dict[str, Any]] = []
    window_events = [e for e in plat_events if start_dt is None or (start_dt <= e["ts"] < end_dt)]
    if start_dt is not None and end_dt is not None:
        if in_window_snap_count == 0:
            telemetry_uncertain.append(
                {
                    "kind": "uncertain",
                    "reason": "missing_policy_snapshots",
                    "start_utc": _fmt_utc(start_dt),
                    "end_utc": _fmt_utc(end_dt),
                    "source": "telemetry_check",
                    "affected_repositories": ["*"],
                    "detail": "No policy snapshots observed inside the requested observation window.",
                }
            )
        if len(window_events) == 0:
            telemetry_uncertain.append(
                {
                    "kind": "uncertain",
                    "reason": "missing_platform_evidence",
                    "start_utc": _fmt_utc(start_dt),
                    "end_utc": _fmt_utc(end_dt),
                    "source": "telemetry_check",
                    "affected_repositories": ["*"],
                    "detail": "No platform review evidence observed inside the requested observation window.",
                }
            )

    all_incidents = sorted(
        pol_uncertain + plat_incidents + telemetry_uncertain,
        key=lambda x: (x["start_utc"], x["kind"], x["reason"]),
    )
    uncertain_intervals = [inc for inc in all_incidents if inc["kind"] == "uncertain"]
    incident_counts = Counter(inc["kind"] for inc in all_incidents)

    segments: list[dict[str, Any]] = []
    if start_dt is not None and end_dt is not None:
        cut_points = sorted({_parse_utc(it["timestamp_utc"], "cut") for it in strictly_mid_window_splitting})
        boundaries = [start_dt] + cut_points + [end_dt]
        # Identify PRs with clean reviews spanning multiple configuration regimes so shared outcomes are never double-counted
        pr_seg_membership: dict[tuple[str, int], set[int]] = {}
        seg_event_lists: list[list[dict[str, Any]]] = []
        for seg_idx in range(len(boundaries) - 1):
            seg_s, seg_e = boundaries[seg_idx], boundaries[seg_idx + 1]
            s_evs = [e for e in window_events if seg_s <= e["ts"] < seg_e]
            seg_event_lists.append(s_evs)
            for e in s_evs:
                if e["incident_kind"] is None and e["pr_number"] is not None:
                    pr_seg_membership.setdefault((e["repo"].lower(), e["pr_number"]), set()).add(seg_idx)
        cross_regime_prs = {pk for pk, segs in pr_seg_membership.items() if len(segs) > 1}

        for seg_idx in range(len(boundaries) - 1):
            seg_s, seg_e = boundaries[seg_idx], boundaries[seg_idx + 1]
            seg_events = seg_event_lists[seg_idx]
            triggering = [
                it["intervention_id"]
                for it in in_window_interventions
                if it["splits_window"] and _parse_utc(it["timestamp_utc"], "trig") == seg_s
            ]
            overlapping_uncertain = [
                ui["reason"]
                for ui in uncertain_intervals
                if _interval_overlaps_segment(
                    _parse_utc(ui["start_utc"], "ui_s"),
                    _parse_utc(ui["end_utc"], "ui_e"),
                    seg_s,
                    seg_e,
                )
            ]
            segments.append(
                {
                    "segment_index": seg_idx,
                    "start_utc": _fmt_utc(seg_s),
                    "end_utc": _fmt_utc(seg_e),
                    "triggering_interventions": triggering,
                    "has_uncertain_interval": len(overlapping_uncertain) > 0,
                    "uncertain_reasons": sorted(set(overlapping_uncertain)),
                    **_summarize_segment_events(seg_events, cross_regime_prs=cross_regime_prs),
                }
            )
    else:
        segments.append(
            {
                "segment_index": 0,
                "start_utc": None,
                "end_utc": None,
                "triggering_interventions": [],
                "has_uncertain_interval": len(uncertain_intervals) > 0,
                "uncertain_reasons": sorted({ui["reason"] for ui in uncertain_intervals}),
                **_summarize_segment_events(plat_events),
            }
        )

    cat_counts = Counter(cat for it in interventions for cat in it["change_categories"])
    history: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "record_kind": HISTORY_KIND,
        "manual_diary_required": False,
        "operational_failures_separated_from_quality": True,
        "window": {
            "start_utc": _fmt_utc(start_dt) if start_dt else None,
            "end_utc": _fmt_utc(end_dt) if end_dt else None,
            "timezone": "UTC",
            "boundary_semantics": "half_open_utc",
            "mid_window_intervention_count": len(strictly_mid_window_splitting),
            "window_segmented": len(segments) > 1,
        },
        "sources_ingested": {
            "policy_snapshots": len(policy_snapshots or []),
            "workflow_revisions": len(workflow_revisions or []),
            "toolkit_versions": len(toolkit_versions or []),
            "platform_evidence_records": len(platform_evidence or []),
        },
        "policy_coverage_version": POLICY_COVERAGE_VERSION,
        "policy_coverage": policy_coverage,
        "summary": {
            "total_interventions": len(interventions),
            "interventions_by_category": dict(sorted(cat_counts.items())),
            "incidents_by_kind": {k: incident_counts.get(k, 0) for k in ("outage", "quota", "fallback", "uncertain")},
            "uncertain_interval_count": len(uncertain_intervals),
            "segment_count": len(segments),
        },
        "interventions": interventions,
        "operational_incidents": all_incidents,
        "uncertain_intervals": uncertain_intervals,
        "segments": segments,
    }
    history["history_digest"] = _canonical_digest(history)
    # Enforce privacy & semantic invariants before emitting derived output
    return verify_history_manifest(history)


def _validate_incident_by_kind(by_kind: Any, expected_total: int, path: str) -> None:
    mapping = _require_dict(by_kind, path)
    total = 0
    for k, v in mapping.items():
        if not isinstance(k, str) or k not in INCIDENT_KINDS:
            raise HistoryError(f"{path} contains unsupported incident kind")
        if not _is_int(v) or v < 0:
            raise HistoryError(f"{path}.{k} must be a non-negative integer")
        total += v
    if total != expected_total:
        raise HistoryError(f"{path} does not sum to total")


def verify_history_manifest(doc: Any) -> dict[str, Any]:
    """Verify schema version, structural/semantic invariants, privacy, and history_digest."""
    mapping = _require_dict(doc, "history")
    if not _is_int(mapping.get("schema_version")) or mapping.get("schema_version") != SCHEMA_VERSION:
        raise HistoryError(f"history.schema_version must be {SCHEMA_VERSION}")
    if mapping.get("record_kind") != HISTORY_KIND:
        raise HistoryError("history.record_kind must be 'intervention_history'")
    if mapping.get("manual_diary_required") is not False:
        raise HistoryError("history.manual_diary_required must be false")
    if mapping.get("operational_failures_separated_from_quality") is not True:
        raise HistoryError("history.operational_failures_separated_from_quality must be true")

    claimed = mapping.get("history_digest")
    if not isinstance(claimed, str) or len(claimed) != 12:
        raise HistoryError("history.history_digest is missing or malformed")
    payload = {k: v for k, v in mapping.items() if k != "history_digest"}
    if _canonical_digest(payload) != claimed:
        raise HistoryError("history_digest integrity check failed")
    serialized = json.dumps(payload, sort_keys=True)
    if OP._has_privacy_leak(serialized):
        raise HistoryError("history contains sensitive token, path, or session identifier")

    summary = _require_dict(mapping.get("summary"), "history.summary")
    window = _require_dict(mapping.get("window"), "history.window")
    if "policy_coverage_version" in mapping and (
            not _is_int(mapping["policy_coverage_version"])
            or not 2 <= mapping["policy_coverage_version"] <= POLICY_COVERAGE_VERSION
            or "policy_coverage" not in mapping):
        raise HistoryError("Unsupported policy coverage version")
    coverage = _require_dict(mapping.get("policy_coverage", {}), "history.policy_coverage")
    if coverage:
        low = _parse_utc(window.get("start_utc"), "history.window.start_utc")
        high = _parse_utc(window.get("end_utc"), "history.window.end_utc")
        for repo, spans in coverage.items():
            if _require_repo_or_wildcard(repo, "policy coverage repository") != repo.lower() or repo == "*":
                raise HistoryError("Policy coverage requires canonical repository names")
            if not isinstance(spans, list) or not spans:
                raise HistoryError("Policy coverage requires non-empty intervals")
            previous = low
            for raw in spans:
                span = _require_dict(raw, "policy coverage interval")
                start = _parse_utc(span.get("start_utc"), "policy coverage start")
                end = _parse_utc(span.get("end_utc"), "policy coverage end")
                if not previous <= start < end <= high:
                    raise HistoryError("Policy coverage intervals overlap or are outside the window")
                previous = end
    for list_key in ("interventions", "operational_incidents", "uncertain_intervals", "segments"):
        if not isinstance(mapping.get(list_key), list):
            raise HistoryError(f"history.{list_key} must be a JSON array")

    interventions = mapping["interventions"]
    incidents = mapping["operational_incidents"]
    uncertain = mapping["uncertain_intervals"]
    segments = mapping["segments"]

    # Reconcile intervention schemas, sources, and splitting flags
    interventions_by_id: dict[str, dict[str, Any]] = {}
    for i, it in enumerate(interventions):
        obj = _require_dict(it, f"history.interventions[{i}]")
        iid = _require_str(obj.get("intervention_id"), f"history.interventions[{i}].intervention_id", max_len=32)
        _parse_utc(obj.get("timestamp_utc"), f"history.interventions[{i}].timestamp_utc")
        src = _require_str(obj.get("source"), f"history.interventions[{i}].source", max_len=40)
        if src not in INTERVENTION_SOURCES:
            raise HistoryError(f"history.interventions[{i}].source is unsupported")
        expected_splits = src != "platform_evidence"
        if obj.get("splits_window") is not expected_splits:
            raise HistoryError(f"history.interventions[{i}].splits_window disagrees with source")
        interventions_by_id[iid] = obj
    if not _is_int(summary.get("total_interventions")) or summary["total_interventions"] != len(interventions):
        raise HistoryError("history.summary.total_interventions does not match interventions length")

    # Reconcile incident & uncertain counts AND exact uncertain_intervals contents
    inc_counter: Counter[str] = Counter()
    expected_uncertain: list[dict[str, Any]] = []
    for i, inc in enumerate(incidents):
        obj = _require_dict(inc, f"history.operational_incidents[{i}]")
        kind = _require_str(obj.get("kind"), f"history.operational_incidents[{i}].kind", max_len=32)
        if kind not in INCIDENT_KINDS:
            raise HistoryError(f"history.operational_incidents[{i}].kind is unsupported")
        inc_counter[kind] += 1
        if kind == "uncertain":
            expected_uncertain.append(obj)
    inc_by_kind = _require_dict(summary.get("incidents_by_kind"), "history.summary.incidents_by_kind")
    for k in ("outage", "quota", "fallback", "uncertain"):
        if not _is_int(inc_by_kind.get(k)) or inc_by_kind[k] != inc_counter.get(k, 0):
            raise HistoryError(f"history.summary.incidents_by_kind.{k} does not match operational_incidents")
    if not _is_int(summary.get("uncertain_interval_count")) or summary["uncertain_interval_count"] != len(uncertain):
        raise HistoryError("history.summary.uncertain_interval_count does not match uncertain_intervals length")
    if uncertain != expected_uncertain:
        raise HistoryError("history.uncertain_intervals does not match uncertain entries in operational_incidents")

    # Reconcile segment count, expected splitting boundaries/triggers, and quality/incident totals
    if not _is_int(summary.get("segment_count")) or summary["segment_count"] != len(segments):
        raise HistoryError("history.summary.segment_count does not match segments length")
    if len(segments) < 1:
        raise HistoryError("history.segments must contain at least one segment")
    if window.get("window_segmented") != (len(segments) > 1):
        raise HistoryError("history.window.window_segmented disagrees with segments count")

    win_s_raw, win_e_raw = window.get("start_utc"), window.get("end_utc")
    bounded = win_s_raw is not None or win_e_raw is not None
    expected_triggers_by_ts: dict[datetime, set[str]] = {}
    if bounded:
        win_s = _parse_utc(win_s_raw, "history.window.start_utc")
        win_e = _parse_utc(win_e_raw, "history.window.end_utc")
        if win_e <= win_s:
            raise HistoryError("history.window.end_utc must be after start_utc")
        splitting_in_win = [
            it for it in interventions
            if it["splits_window"] and win_s <= _parse_utc(it["timestamp_utc"], "it.ts") < win_e
        ]
        strictly_mid = [it for it in splitting_in_win if _parse_utc(it["timestamp_utc"], "it.ts") > win_s]
        if window.get("mid_window_intervention_count") != len(strictly_mid):
            raise HistoryError("history.window.mid_window_intervention_count does not match splitting interventions")
        expected_cuts = sorted({_parse_utc(it["timestamp_utc"], "it.ts") for it in strictly_mid})
        expected_bounds = [win_s] + expected_cuts + [win_e]
        if len(segments) != len(expected_bounds) - 1:
            raise HistoryError("history.segments count does not match expected splitting boundaries")
        for it in splitting_in_win:
            its = _parse_utc(it["timestamp_utc"], "it.ts")
            expected_triggers_by_ts.setdefault(its, set()).add(it["intervention_id"])

    prev_end: datetime | None = None
    for idx, seg in enumerate(segments):
        s_obj = _require_dict(seg, f"history.segments[{idx}]")
        if s_obj.get("segment_index") != idx:
            raise HistoryError(f"history.segments[{idx}].segment_index is out of order")
        trigs = s_obj.get("triggering_interventions")
        if not isinstance(trigs, list):
            raise HistoryError(f"history.segments[{idx}].triggering_interventions must be a JSON array")
        for tid in trigs:
            if not isinstance(tid, str) or tid not in interventions_by_id:
                raise HistoryError(f"history.segments[{idx}] references unknown intervention_id")
            if not interventions_by_id[tid]["splits_window"]:
                raise HistoryError(f"history.segments[{idx}] references non-splitting intervention_id")
        rq = _require_dict(s_obj.get("reviewer_quality"), f"history.segments[{idx}].reviewer_quality")
        oi = _require_dict(s_obj.get("operational_incidents"), f"history.segments[{idx}].operational_incidents")
        tot_obs = s_obj.get("total_observations")
        clean_ex = rq.get("clean_executions")
        eval_den = rq.get("evaluated_denominator")
        fp_den = rq.get("evaluated_first_pass_denominator")
        fp_cnt = rq.get("first_pass_clean_count")
        ev_cnt = rq.get("eventual_clean_count")
        clean_den = rq.get("evaluated_clean_denominator")
        excl_ops = rq.get("operational_failures_excluded_from_quality")
        oi_tot = oi.get("total")
        if not all(_is_int(v) and v >= 0 for v in (tot_obs, clean_ex, eval_den, fp_den, fp_cnt, ev_cnt, clean_den, excl_ops, oi_tot)):
            raise HistoryError(f"history.segments[{idx}] contains invalid numeric quality/incident totals")
        if tot_obs != clean_ex + oi_tot or excl_ops != oi_tot:
            raise HistoryError(f"history.segments[{idx}] observation totals do not reconcile")
        if not (eval_den <= clean_ex and fp_den <= eval_den and fp_cnt <= fp_den and fp_cnt <= ev_cnt <= eval_den and clean_den <= ev_cnt):
            raise HistoryError(f"history.segments[{idx}] reviewer_quality denominators/numerators are inconsistent")
        if rq.get("first_pass_clean_rate") != _rate(fp_cnt, fp_den):
            raise HistoryError(f"history.segments[{idx}].reviewer_quality.first_pass_clean_rate does not match counts")
        if rq.get("eventual_clean_rate") != _rate(ev_cnt, eval_den):
            raise HistoryError(f"history.segments[{idx}].reviewer_quality.eventual_clean_rate does not match counts")
        if oi.get("incident_rate") != _rate(oi_tot, tot_obs):
            raise HistoryError(f"history.segments[{idx}].operational_incidents.incident_rate does not match counts")
        by_cohort = _require_dict(s_obj.get("by_cohort"), f"history.segments[{idx}].by_cohort")
        for ckey, cval in by_cohort.items():
            c_obj = _require_dict(cval, f"history.segments[{idx}].by_cohort.{ckey}")
            crq = _require_dict(c_obj.get("reviewer_quality"), f"history.segments[{idx}].by_cohort.{ckey}.reviewer_quality")
            coi = _require_dict(c_obj.get("operational_incidents"), f"history.segments[{idx}].by_cohort.{ckey}.operational_incidents")
            c_tot = c_obj.get("total_observations")
            c_clean_ex = crq.get("clean_executions")
            c_eval = crq.get("evaluated_denominator")
            c_fp_den = crq.get("evaluated_first_pass_denominator")
            c_miss = crq.get("missing_outcome_count")
            c_clean_den = crq.get("evaluated_clean_denominator")
            c_fp_cnt = crq.get("first_pass_clean_count")
            c_ev_cnt = crq.get("eventual_clean_count")
            c_oi_tot = coi.get("total")
            if not all(_is_int(v) and v >= 0 for v in (c_tot, c_clean_ex, c_eval, c_fp_den, c_miss, c_clean_den, c_fp_cnt, c_ev_cnt, c_oi_tot)):
                raise HistoryError(f"history.segments[{idx}].by_cohort.{ckey} has invalid counts")
            if c_tot != c_clean_ex + c_oi_tot:
                raise HistoryError(f"history.segments[{idx}].by_cohort.{ckey} observation/incident totals do not reconcile")
            _validate_incident_by_kind(
                coi.get("by_kind"),
                c_oi_tot,
                f"history.segments[{idx}].by_cohort.{ckey}.operational_incidents.by_kind",
            )
            if not (
                c_eval <= c_clean_ex
                and c_miss == c_clean_ex - c_eval
                and c_fp_den <= c_eval
                and c_fp_cnt <= c_fp_den
                and c_fp_cnt <= c_ev_cnt <= c_eval
                and c_clean_den <= c_ev_cnt
            ):
                raise HistoryError(f"history.segments[{idx}].by_cohort.{ckey} reviewer_quality bounds are inconsistent")
            if crq.get("first_pass_clean_rate") != _rate(c_fp_cnt, c_fp_den) or crq.get("eventual_clean_rate") != _rate(c_ev_cnt, c_eval):
                raise HistoryError(f"history.segments[{idx}].by_cohort.{ckey} rates do not match counts")
        _validate_incident_by_kind(
            oi.get("by_kind"),
            oi_tot,
            f"history.segments[{idx}].operational_incidents.by_kind",
        )

        if bounded:
            seg_s = _parse_utc(s_obj.get("start_utc"), f"history.segments[{idx}].start_utc")
            seg_e = _parse_utc(s_obj.get("end_utc"), f"history.segments[{idx}].end_utc")
            if seg_s != expected_bounds[idx] or seg_e != expected_bounds[idx + 1]:
                raise HistoryError(f"history.segments[{idx}] boundaries do not match expected splitting regime")
            exp_trigs = expected_triggers_by_ts.get(seg_s, set())
            if set(trigs) != exp_trigs or len(trigs) != len(exp_trigs):
                raise HistoryError(f"history.segments[{idx}].triggering_interventions does not match splitting interventions at segment start")
            prev_end = seg_e
    if bounded and prev_end != win_e:
        raise HistoryError("history.segments[-1].end_utc does not match window.end_utc")

    return mapping


def _verify_baseline_window(base_doc: Any) -> tuple[str, str]:
    """Verify baseline manifest schema_version, digest integrity, and return (start_utc, end_utc)."""
    doc = _require_dict(base_doc, "baseline")
    if not _is_int(doc.get("schema_version")) or doc.get("schema_version") != OP.SCHEMA_VERSION:
        raise HistoryError(f"baseline.schema_version must be {OP.SCHEMA_VERSION}")
    if doc.get("record_kind") != OP.BASELINE_KIND:
        raise HistoryError("baseline file must be an observation_baseline manifest")
    claimed = doc.get("baseline_digest")
    if not isinstance(claimed, str) or len(claimed) != 12:
        raise HistoryError("baseline.baseline_digest is missing or malformed")
    payload = {k: v for k, v in doc.items() if k != "baseline_digest"}
    if _canonical_digest(payload) != claimed:
        raise HistoryError("baseline_digest integrity check failed")
    if OP._has_privacy_leak(json.dumps(payload, sort_keys=True)):
        raise HistoryError("baseline contains sensitive token, path, or session identifier")
    base_win = _require_dict(doc.get("window"), "baseline.window")
    b_start = _require_str(base_win.get("start_utc"), "baseline.window.start_utc", max_len=64)
    b_end = _require_str(base_win.get("end_utc"), "baseline.window.end_utc", max_len=64)
    _parse_utc(b_start, "baseline.window.start_utc")
    _parse_utc(b_end, "baseline.window.end_utc")
    return b_start, b_end


def _render_markdown(history: dict[str, Any]) -> str:
    win = history["window"]
    summ = history["summary"]
    lines = [
        "# Derived Intervention History (`v1`)",
        "",
        f"- **History digest:** `{history['history_digest']}`",
        f"- **Window:** `{win['start_utc']}` to `{win['end_utc']}` (`window_segmented={win['window_segmented']}`, mid-window interventions={win['mid_window_intervention_count']})",
        f"- **Derived interventions:** {summ['total_interventions']} (manual diary required: `{history['manual_diary_required']}`)",
        f"- **Operational incidents (separated from reviewer quality):** outage={summ['incidents_by_kind']['outage']}, quota={summ['incidents_by_kind']['quota']}, fallback={summ['incidents_by_kind']['fallback']}, uncertain={summ['incidents_by_kind']['uncertain']}",
        "",
        "## Segments",
        "",
        "| Segment | Start (UTC) | End (UTC) | Evaluated quality n | Median exchanges | Operational incidents | Uncertain |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for seg in history["segments"]:
        rq = seg["reviewer_quality"]
        oi = seg["operational_incidents"]
        lines.append(
            f"| {seg['segment_index']} | `{seg['start_utc']}` | `{seg['end_utc']}` | {rq['evaluated_denominator']} | {rq['median_exchanges']} | {oi['total']} | `{seg['has_uncertain_interval']}` |"
        )
    if history["interventions"]:
        lines.extend(["", "## Interventions", ""])
        for it in history["interventions"]:
            lines.append(
                f"- `{it['timestamp_utc']}` (`{it['source']}`) — categories: `{', '.join(it['change_categories'])}` · repos: `{', '.join(it['affected_repositories'])}` · cohorts: `{', '.join(it['affected_cohorts'])}`"
            )
    return "\n".join(lines) + "\n"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Derive dated intervention history and segmented cohort comparisons from platform/policy/pin/Toolkit evidence."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_der = sub.add_parser("derive", help="Derive dated intervention history and segmented comparisons.")
    p_der.add_argument("--bundle", help="Optional combined JSON bundle containing policy_snapshots, workflow_revisions, toolkit_versions, and/or platform_evidence.")
    p_der.add_argument("--policy-snapshots", help="Optional policy snapshots JSON/JSONL.")
    p_der.add_argument("--workflow-revisions", help="Optional workflow revisions JSON/JSONL.")
    p_der.add_argument("--toolkit-versions", help="Optional Toolkit versions JSON/JSONL.")
    p_der.add_argument("--platform-evidence", help="Optional platform evidence JSON/JSONL.")
    p_der.add_argument("--baseline", help="Optional day-zero baseline manifest JSON (supplies window_start_utc and window_end_utc).")
    p_der.add_argument("--window-start", help="Optional UTC window start (ISO-8601 UTC).")
    p_der.add_argument("--window-end", help="Optional UTC window end (ISO-8601 UTC).")
    p_der.add_argument("--max-gap-hours", type=int, default=DEFAULT_MAX_GAP_HOURS, help="Maximum policy snapshot gap in hours before flagging uncertain interval.")
    p_der.add_argument("--format", choices=("json", "markdown"), default="json")

    p_val = sub.add_parser("validate", help="Validate a derived intervention_history JSON artifact.")
    p_val.add_argument("--history", required=True, help="Path to intervention_history JSON file.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "validate":
            doc = verify_history_manifest(_read_json(args.history, "history"))
            sys.stdout.write(
                json.dumps(
                    {
                        "valid": True,
                        "history_digest": doc["history_digest"],
                        "total_interventions": doc["summary"]["total_interventions"],
                    },
                    indent=2,
                )
                + "\n"
            )
            return 0

        if args.command == "derive":
            policy_snapshots: list[dict[str, Any]] = []
            workflow_revisions: list[dict[str, Any]] = []
            toolkit_versions: list[dict[str, Any]] = []
            platform_evidence: list[dict[str, Any]] = []
            win_start = args.window_start
            win_end = args.window_end

            if args.bundle:
                bundle = _require_dict(_read_json(args.bundle, "bundle"), "bundle")
                for key, target in (
                    ("policy_snapshots", policy_snapshots),
                    ("workflow_revisions", workflow_revisions),
                    ("toolkit_versions", toolkit_versions),
                    ("platform_evidence", platform_evidence),
                ):
                    if key in bundle and bundle[key] is not None:
                        if not isinstance(bundle[key], list):
                            raise HistoryError(f"bundle.{key} must be a JSON array")
                        for idx, item in enumerate(bundle[key]):
                            if not isinstance(item, dict):
                                raise HistoryError(f"bundle.{key}[{idx}] must be a JSON object")
                        target.extend(bundle[key])
                if "window_start_utc" in bundle and bundle["window_start_utc"] is not None:
                    b_ws = _require_str(bundle["window_start_utc"], "bundle.window_start_utc", max_len=64)
                    if win_start is None:
                        win_start = b_ws
                if "window_end_utc" in bundle and bundle["window_end_utc"] is not None:
                    b_we = _require_str(bundle["window_end_utc"], "bundle.window_end_utc", max_len=64)
                    if win_end is None:
                        win_end = b_we

            if args.policy_snapshots:
                policy_snapshots.extend(_read_list_or_jsonl(args.policy_snapshots, "policy_snapshots", "policy_snapshots"))
            if args.workflow_revisions:
                workflow_revisions.extend(_read_list_or_jsonl(args.workflow_revisions, "workflow_revisions", "workflow_revisions"))
            if args.toolkit_versions:
                toolkit_versions.extend(_read_list_or_jsonl(args.toolkit_versions, "toolkit_versions", "toolkit_versions"))
            if args.platform_evidence:
                platform_evidence.extend(_read_list_or_jsonl(args.platform_evidence, "platform_evidence", "platform_evidence"))

            if args.baseline:
                b_start, b_end = _verify_baseline_window(_read_json(args.baseline, "baseline"))
                if win_start is not None and _parse_utc(win_start, "window_start") != _parse_utc(b_start, "baseline.window.start_utc"):
                    raise HistoryError("--window-start conflicts with baseline.window.start_utc")
                if win_end is not None and _parse_utc(win_end, "window_end") != _parse_utc(b_end, "baseline.window.end_utc"):
                    raise HistoryError("--window-end conflicts with baseline.window.end_utc")
                win_start, win_end = b_start, b_end

            history = build_intervention_history(
                policy_snapshots=policy_snapshots,
                workflow_revisions=workflow_revisions,
                toolkit_versions=toolkit_versions,
                platform_evidence=platform_evidence,
                window_start_utc=win_start,
                window_end_utc=win_end,
                max_gap_hours=args.max_gap_hours,
            )
            if args.format == "markdown":
                sys.stdout.write(_render_markdown(history))
            else:
                sys.stdout.write(json.dumps(history, indent=2) + "\n")
            return 0

        raise HistoryError("Unsupported command")
    except (HistoryError, OP.ProtocolError, DR.PolicyError, DR.DuplicateKeyError, RP.CatalogError, ValueError, OSError) as exc:
        sys.stderr.write(f"error: {_sanitize_stderr(str(exc))}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
