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
  missing/malformed telemetry and excessive snapshot gaps).
- Segments observation windows at mid-window interventions and computes cohort
  comparisons while strictly separating operational failures from reviewer quality.

Strictly read-only and offline: never calls GitHub, never mutates settings or
policy, never emits raw PR/comment/prompt text, local paths, tokens, or session IDs.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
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
UNCERTAIN_ROUTE_STATUSES = frozenset({"absent", "malformed", "unbound", "head_mismatch"})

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
        return _require_str(value, path, max_len=200)
    if isinstance(value, list):
        return [_sanitize_value(item, f"{path}[{i}]", depth=depth + 1) for i, item in enumerate(value)]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in sorted(value.items()):
            key = _require_str(k, f"{path}.<key>", max_len=80)
            out[key] = _sanitize_value(v, f"{path}.{key}", depth=depth + 1)
        return out
    raise HistoryError(f"{path} has unsupported value type")


def _contains_unknown(value: Any) -> bool:
    """Recursively check whether a sanitized structure contains unexpected 'unknown' values or statuses."""
    if value == UNKNOWN:
        return True
    if isinstance(value, list):
        return any(_contains_unknown(item) for item in value)
    if isinstance(value, dict):
        if value.get("status") == UNKNOWN:
            return value.get("reason") != "not_exposed_by_api"
        if value.get("complete") is False:
            return True
        return any(_contains_unknown(v) for v in value.values())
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
        if len(disc_unknowns) > 0:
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
                if _contains_unknown(val):
                    missing_fields.append(f"{slug}:{key}")

        for pin_key in ("workflow_pins", "pins", "workflows"):
            if pin_key in obj:
                val = _sanitize_value(obj[pin_key], f"policy_snapshots[{idx}].{pin_key}")
                workflow_pins[pin_key] = val
                if _contains_unknown(val):
                    missing_fields.append(f"{slug}:{pin_key}")

        repo_unknowns = obj.get("unknowns")
        if repo_unknowns is not None:
            if not isinstance(repo_unknowns, list):
                raise HistoryError(f"policy_snapshots[{idx}].repositories.unknowns must be a JSON array")
            if len(repo_unknowns) > 0:
                missing_fields.append(f"{slug}:unknowns")

        for r_key in ("routing", "model", "effort", "prompt_digest", "severity_policy"):
            if r_key in obj:
                routing_cfg[r_key] = _sanitize_value(obj[r_key], f"policy_snapshots[{idx}].{r_key}")

        cohorts = _normalize_cohort_list(obj.get("affected_cohorts"), f"policy_snapshots[{idx}].affected_cohorts")
        if not cohorts and isinstance(obj.get("category"), str):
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
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Diff chronological policy snapshots to emit dated interventions and uncertain intervals."""
    parsed = [_extract_policy_snapshot_repos(s, i) for i, s in enumerate(snapshots)]
    parsed.sort(key=lambda item: item[0])

    interventions: list[dict[str, Any]] = []
    uncertain: list[dict[str, Any]] = []

    prev_ts: datetime | None = None
    prev_repos: dict[str, dict[str, Any]] = {}

    for ts, repo_states, missing_fields in parsed:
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
            gap_hours = (ts - prev_ts).total_seconds() / 3600.0
            if gap_hours > max_gap_hours:
                all_slugs = sorted(
                    {r["slug"] for r in prev_repos.values()} | {r["slug"] for r in repo_states.values()}
                )
                uncertain.append(
                    {
                        "kind": "uncertain",
                        "reason": "telemetry_gap",
                        "start_utc": _fmt_utc(prev_ts),
                        "end_utc": _fmt_utc(ts),
                        "source": "policy_snapshot",
                        "affected_repositories": all_slugs,
                        "detail": f"Policy snapshot gap of {gap_hours:.1f}h exceeds max_gap_hours ({max_gap_hours}h).",
                    }
                )

            for low in sorted(set(prev_repos) & set(repo_states)):
                before = prev_repos[low]
                after = repo_states[low]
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
        prev_repos = repo_states

    return interventions, uncertain


def _derive_workflow_revision_interventions(
    revisions: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Diff chronological workflow pin / prompt / severity / routing revisions."""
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

        normalized.append(
            {
                "ts": ts,
                "workflow": workflow,
                "repos": repos,
                "cohorts": cohorts,
                "state": state,
            }
        )

    normalized.sort(key=lambda item: (item["workflow"], item["ts"]))
    interventions: list[dict[str, Any]] = []
    last_by_wf: dict[str, dict[str, Any]] = {}

    field_to_cat = (
        ("commit_sha", "workflow_pin"),
        ("routing", "routing"),
        ("model", "model"),
        ("effort", "effort"),
        ("prompt_digest", "prompt"),
        ("severity_policy", "severity"),
        ("review_policy", "review_policy"),
    )

    for rec in normalized:
        key = rec["workflow"]
        prev = last_by_wf.get(key)
        if prev is not None:
            changed_cats: list[str] = []
            diff_before: dict[str, Any] = {}
            diff_after: dict[str, Any] = {}
            for field, cat in field_to_cat:
                b_val = prev["state"].get(field)
                a_val = rec["state"].get(field)
                if b_val != a_val:
                    changed_cats.append(cat)
                    diff_before[field] = b_val
                    diff_after[field] = a_val
            if prev["repos"] != rec["repos"]:
                changed_cats.append("routing")
                diff_before["affected_repositories"] = prev["repos"]
                diff_after["affected_repositories"] = rec["repos"]
            if changed_cats:
                cohorts = sorted(set(prev["cohorts"]) | set(rec["cohorts"])) or [f"workflow:{rec['workflow']}"]
                affected_repos = sorted(set(prev["repos"]) | set(rec["repos"]))
                entry = {
                    "timestamp_utc": _fmt_utc(rec["ts"]),
                    "source": "workflow_pin",
                    "workflow": rec["workflow"],
                    "change_categories": sorted(set(changed_cats)),
                    "affected_repositories": affected_repos,
                    "affected_cohorts": cohorts,
                    "before": diff_before,
                    "after": diff_after,
                }
                entry["intervention_id"] = _canonical_digest(entry)
                interventions.append(entry)
        last_by_wf[key] = rec

    return interventions


def _derive_toolkit_version_interventions(
    versions: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Diff chronological Toolkit version observations to emit dated interventions."""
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
    interventions: list[dict[str, Any]] = []
    prev: dict[str, Any] | None = None

    field_to_cat = (
        ("version", "toolkit_version"),
        ("commit_sha", "toolkit_version"),
        ("routing", "routing"),
        ("model", "model"),
        ("effort", "effort"),
        ("prompt_digest", "prompt"),
        ("severity_policy", "severity"),
        ("review_policy", "review_policy"),
    )

    for rec in normalized:
        if prev is not None:
            changed_cats: list[str] = []
            diff_before: dict[str, Any] = {}
            diff_after: dict[str, Any] = {}
            for field, cat in field_to_cat:
                b_val = prev["state"].get(field)
                a_val = rec["state"].get(field)
                if b_val != a_val:
                    changed_cats.append(cat)
                    diff_before[field] = b_val
                    diff_after[field] = a_val
            if prev["repos"] != rec["repos"]:
                changed_cats.append("toolkit_version")
                diff_before["affected_repositories"] = prev["repos"]
                diff_after["affected_repositories"] = rec["repos"]
            if changed_cats:
                cohorts = sorted(set(prev["cohorts"]) | set(rec["cohorts"])) or ["toolkit:all"]
                affected_repos = sorted(set(prev["repos"]) | set(rec["repos"]))
                entry = {
                    "timestamp_utc": _fmt_utc(rec["ts"]),
                    "source": "toolkit_version",
                    "change_categories": sorted(set(changed_cats)),
                    "affected_repositories": affected_repos,
                    "affected_cohorts": cohorts,
                    "before": diff_before,
                    "after": diff_after,
                }
                entry["intervention_id"] = _canonical_digest(entry)
                interventions.append(entry)
        prev = rec

    return interventions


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
    """Classify observable operational incidents strictly separately from reviewer quality.

    Returns (incident_kind, detail_reason) or (None, None) for normal clean execution.
    """
    fc = failure_category.lower() if isinstance(failure_category, str) else None
    trig = trigger.lower() if isinstance(trigger, str) else None
    outc = outcome.lower() if isinstance(outcome, str) else None

    if route_status in UNCERTAIN_ROUTE_STATUSES:
        return "uncertain", f"route_{route_status}"

    # Check attempt-level failures for fallback or terminal operational failure
    attempt_failures: list[str] = []
    for att in attempts:
        a_out = str(att.get("outcome") or "").lower()
        a_fc = str(att.get("failure_category") or "").lower() if att.get("failure_category") is not None else None
        a_http = att.get("http_status") if _is_int(att.get("http_status")) else None
        if a_out == "failed" or a_fc:
            if a_fc in QUOTA_CATEGORIES:
                attempt_failures.append("quota")
            elif a_fc in OUTAGE_CATEGORIES or (a_http is not None and (a_http == 429 or a_http >= 500)):
                attempt_failures.append("outage")
            else:
                attempt_failures.append("uncertain")

    # Fallback: explicit flag, failed earlier attempt(s) then succeeded, or copilot_fallback trigger
    if trig == "copilot_fallback" or outc == "fallback" or fallback_flag is True:
        return "fallback", "copilot_fallback" if trig == "copilot_fallback" else "route_fallback"
    if len(attempts) > 1 and succeeded is not None and attempt_failures:
        return "fallback", f"fallback_after_{attempt_failures[0]}"
    if failed_attempts_count is not None and failed_attempts_count > 0:
        if succeeded is not None or outc == "succeeded":
            return "fallback", "fallback_after_failed_attempt"
        return "outage", "failed_attempts"

    # Direct terminal failure categories
    if fc in QUOTA_CATEGORIES:
        return "quota", fc
    if fc in OUTAGE_CATEGORIES or (http_status is not None and (http_status == 429 or http_status >= 500)):
        return "outage", fc or f"http_{http_status}"
    if fc == UNKNOWN or outc == "unknown":
        return "uncertain", "unknown_failure_category"

    # All-failed route.attempts without succeeded model (even when top-level outcome is omitted)
    if attempt_failures and succeeded is None:
        if "quota" in attempt_failures:
            return "quota", "attempt_quota"
        if "outage" in attempt_failures:
            return "outage", "attempt_outage"
        return "uncertain", "attempt_unclassified_failure"

    if outc == "failed":
        return "uncertain", "unclassified_failure"

    return None, None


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
            pr_obs_attributed = False

            for e_idx, entry in enumerate(entries or []):
                if not isinstance(entry, dict):
                    raise HistoryError(f"platform_evidence[{idx}].review_evidence.entries[{e_idx}] must be a JSON object")
                emitted_any = True
                e_ts_raw = entry.get("submitted_at") or entry.get("submitted") or pr_ts_raw
                e_ts = _parse_utc(e_ts_raw, f"platform_evidence[{idx}].review_evidence.entries[{e_idx}].submitted_at")
                reviewer = _require_str(entry.get("actor") or entry.get("reviewer") or UNKNOWN, f"platform_evidence[{idx}].entries[{e_idx}].reviewer", max_len=80)

                # Support BOTH nested `route` object AND real `delivery-baseline.py` v1 flattened fields
                route_raw = entry.get("route")
                if route_raw is not None and not isinstance(route_raw, dict):
                    raise HistoryError(f"platform_evidence[{idx}].entries[{e_idx}].route must be a JSON object")
                route_obj = route_raw or {}
                route_status = route_obj.get("status") if "status" in route_obj else entry.get("provenance_status")
                if route_status is not None and not isinstance(route_status, str):
                    raise HistoryError(f"platform_evidence[{idx}].entries[{e_idx}].provenance_status must be a string")

                attempts_raw = route_obj.get("attempts")
                if attempts_raw is not None and not isinstance(attempts_raw, list):
                    raise HistoryError(f"platform_evidence[{idx}].entries[{e_idx}].route.attempts must be a JSON array")
                attempts = []
                for a_idx, att in enumerate(attempts_raw or []):
                    if not isinstance(att, dict):
                        raise HistoryError(f"platform_evidence[{idx}].entries[{e_idx}].route.attempts[{a_idx}] must be a JSON object")
                    attempts.append(att)

                succeeded_raw = route_obj.get("succeeded")
                if succeeded_raw is not None and not isinstance(succeeded_raw, dict):
                    raise HistoryError(f"platform_evidence[{idx}].entries[{e_idx}].route.succeeded must be a JSON object")
                succeeded = succeeded_raw

                fallback_flag = entry.get("fallback")
                if fallback_flag is not None and not isinstance(fallback_flag, bool):
                    raise HistoryError(f"platform_evidence[{idx}].entries[{e_idx}].fallback must be a boolean or null")
                failed_attempts = entry.get("failed_attempts")
                if failed_attempts is not None and (not _is_int(failed_attempts) or failed_attempts < 0):
                    raise HistoryError(f"platform_evidence[{idx}].entries[{e_idx}].failed_attempts must be a non-negative integer or null")

                if isinstance(succeeded, dict):
                    provider = _require_str(succeeded["provider"], "route.provider", max_len=64) if succeeded.get("provider") is not None else UNKNOWN
                    model = _require_str(succeeded["model"], "route.model", max_len=80) if succeeded.get("model") is not None else UNKNOWN
                    effort = _require_str(succeeded["effort"], "route.effort", max_len=32) if succeeded.get("effort") is not None else UNKNOWN
                elif entry.get("succeeded_model") is not None:
                    sm = _require_str(entry["succeeded_model"], f"platform_evidence[{idx}].entries[{e_idx}].succeeded_model", max_len=120)
                    provider, model, effort = _parse_succeeded_model_str(sm)
                    succeeded = {"provider": provider, "model": model, "effort": effort}
                else:
                    provider, model, effort = UNKNOWN, UNKNOWN, UNKNOWN

                inc_kind, inc_reason = _classify_operational_status(
                    route_status=route_status,
                    attempts=attempts,
                    succeeded=succeeded,
                    failure_category=entry.get("failure_category") if isinstance(entry.get("failure_category"), str) else None,
                    http_status=entry.get("http_status") if _is_int(entry.get("http_status")) else None,
                    trigger=entry.get("trigger") if isinstance(entry.get("trigger"), str) else None,
                    outcome=entry.get("outcome") if isinstance(entry.get("outcome"), str) else None,
                    fallback_flag=fallback_flag,
                    failed_attempts_count=failed_attempts,
                )

                # Attribute PR-level observation metrics at most once per PR (never double-count across entries)
                entry_exchanges = entry.get("substantive_exchanges")
                entry_clean = entry.get("first_clean_achieved")
                if entry_exchanges is None and entry_clean is None and inc_kind is None and not pr_obs_attributed:
                    entry_exchanges = obs_exchanges
                    entry_clean = obs_first_clean
                    pr_obs_attributed = True

                events.append(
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
                        "substantive_exchanges": entry_exchanges if _is_int(entry_exchanges) and entry_exchanges >= 0 else None,
                        "first_clean_achieved": entry_clean if isinstance(entry_clean, bool) else None,
                    }
                )

            for f_idx, fail in enumerate(failures or []):
                if not isinstance(fail, dict):
                    raise HistoryError(f"platform_evidence[{idx}].review_evidence.failures[{f_idx}] must be a JSON object")
                emitted_any = True
                f_ts_raw = fail.get("submitted_at") or fail.get("submitted") or pr_ts_raw
                f_ts = _parse_utc(f_ts_raw, f"platform_evidence[{idx}].failures[{f_idx}].submitted_at")
                reviewer = _require_str(fail.get("actor") or fail.get("reviewer") or UNKNOWN, f"platform_evidence[{idx}].failures[{f_idx}].reviewer", max_len=80)
                fc_raw = fail.get("failure_category") if fail.get("failure_category") is not None else fail.get("kind")
                if fc_raw is not None and not isinstance(fc_raw, str):
                    raise HistoryError(f"platform_evidence[{idx}].failures[{f_idx}].kind must be a string")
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
                        "incident_reason": inc_reason or fc,
                        "substantive_exchanges": None,
                        "first_clean_achieved": None,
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

        route_raw = obj.get("route")
        if route_raw is not None and not isinstance(route_raw, dict):
            raise HistoryError(f"platform_evidence[{idx}].route must be a JSON object")
        route_obj = route_raw or {}
        route_status_raw = route_obj.get("status") if "status" in route_obj else obj.get("provenance_status")
        if route_status_raw is not None and not isinstance(route_status_raw, str):
            raise HistoryError(f"platform_evidence[{idx}].route.status must be a string")
        attempts_raw = route_obj.get("attempts")
        if attempts_raw is not None and not isinstance(attempts_raw, list):
            raise HistoryError(f"platform_evidence[{idx}].route.attempts must be a JSON array")
        attempts = []
        for a_idx, att in enumerate(attempts_raw or []):
            if not isinstance(att, dict):
                raise HistoryError(f"platform_evidence[{idx}].route.attempts[{a_idx}] must be a JSON object")
            attempts.append(att)
        succeeded_raw = route_obj.get("succeeded")
        if succeeded_raw is not None and not isinstance(succeeded_raw, dict):
            raise HistoryError(f"platform_evidence[{idx}].route.succeeded must be a JSON object")
        succeeded = succeeded_raw

        if isinstance(succeeded, dict):
            provider = _require_str(succeeded["provider"], f"platform_evidence[{idx}].route.succeeded.provider", max_len=64) if succeeded.get("provider") is not None else UNKNOWN
            model = _require_str(succeeded["model"], f"platform_evidence[{idx}].route.succeeded.model", max_len=80) if succeeded.get("model") is not None else UNKNOWN
            effort = _require_str(succeeded["effort"], f"platform_evidence[{idx}].route.succeeded.effort", max_len=32) if succeeded.get("effort") is not None else UNKNOWN
        elif obj.get("succeeded_model") is not None:
            sm = _require_str(obj["succeeded_model"], f"platform_evidence[{idx}].succeeded_model", max_len=120)
            provider, model, effort = _parse_succeeded_model_str(sm)
            succeeded = {"provider": provider, "model": model, "effort": effort}
        else:
            provider = _require_str(obj["provider"], f"platform_evidence[{idx}].provider", max_len=64) if obj.get("provider") is not None else UNKNOWN
            model = _require_str(obj["model"], f"platform_evidence[{idx}].model", max_len=80) if obj.get("model") is not None else UNKNOWN
            effort = _require_str(obj["effort"], f"platform_evidence[{idx}].effort", max_len=32) if obj.get("effort") is not None else UNKNOWN

        model_cohort_raw = obj.get("model_cohort")
        if model_cohort_raw is not None:
            model_cohort = _require_str(model_cohort_raw, f"platform_evidence[{idx}].model_cohort", max_len=100)
        elif model != UNKNOWN:
            model_cohort = f"{provider}/{model}#{effort}"
        else:
            model_cohort = UNKNOWN

        fc_raw = obj.get("failure_category") if obj.get("failure_category") is not None else obj.get("kind")
        if fc_raw is not None and not isinstance(fc_raw, str):
            raise HistoryError(f"platform_evidence[{idx}].failure_category must be a string")
        http_raw = obj.get("http_status")
        if http_raw is not None and not _is_int(http_raw):
            raise HistoryError(f"platform_evidence[{idx}].http_status must be an integer")
        trig_raw = obj.get("trigger")
        if trig_raw is not None and not isinstance(trig_raw, str):
            raise HistoryError(f"platform_evidence[{idx}].trigger must be a string")
        out_raw = obj.get("outcome")
        if out_raw is not None and not isinstance(out_raw, str):
            raise HistoryError(f"platform_evidence[{idx}].outcome must be a string")
        fallback_flag = obj.get("fallback")
        if fallback_flag is not None and not isinstance(fallback_flag, bool):
            raise HistoryError(f"platform_evidence[{idx}].fallback must be a boolean or null")
        failed_attempts = obj.get("failed_attempts")
        if failed_attempts is not None and (not _is_int(failed_attempts) or failed_attempts < 0):
            raise HistoryError(f"platform_evidence[{idx}].failed_attempts must be a non-negative integer or null")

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


def _summarize_segment_events(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize reviewer quality strictly separately from operational incidents."""
    quality_events = [e for e in events if e["incident_kind"] is None]
    incident_events = [e for e in events if e["incident_kind"] is not None]

    clean_exchanges = sorted(
        e["substantive_exchanges"]
        for e in quality_events
        if e["first_clean_achieved"] is True and e["substantive_exchanges"] is not None
    )
    first_pass_clean = sum(
        1 for e in quality_events if e["first_clean_achieved"] is True and e["substantive_exchanges"] == 0
    )
    eventual_clean = sum(1 for e in quality_events if e["first_clean_achieved"] is True)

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
        q_vals = sorted(
            e["substantive_exchanges"]
            for e in q_grp
            if e["first_clean_achieved"] is True and e["substantive_exchanges"] is not None
        )
        by_cohort[ckey] = {
            "total_observations": len(grp),
            "reviewer_quality": {
                "denominator": len(q_grp),
                "evaluated_clean_denominator": len(q_vals),
                "first_pass_clean_count": sum(1 for e in q_grp if e["first_clean_achieved"] is True and e["substantive_exchanges"] == 0),
                "eventual_clean_count": sum(1 for e in q_grp if e["first_clean_achieved"] is True),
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
            "denominator": len(quality_events),
            "evaluated_clean_denominator": len(clean_exchanges),
            "first_pass_clean_count": first_pass_clean,
            "first_pass_clean_rate": _rate(first_pass_clean, len(quality_events)),
            "eventual_clean_count": eventual_clean,
            "eventual_clean_rate": _rate(eventual_clean, len(quality_events)),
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

    pol_interventions, pol_uncertain = _derive_policy_snapshot_interventions(
        policy_snapshots or [], max_gap_hours=max_gap_hours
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

    # Tag in_window on interventions; strictly_mid_window counts those splitting (start_dt, end_dt)
    in_window_interventions: list[dict[str, Any]] = []
    strictly_mid_window: list[dict[str, Any]] = []
    for item in interventions:
        ts = _parse_utc(item["timestamp_utc"], "intervention.timestamp_utc")
        if start_dt is not None and end_dt is not None:
            in_win = start_dt <= ts < end_dt
            item["in_window"] = in_win
            if in_win:
                in_window_interventions.append(item)
                if ts > start_dt:
                    strictly_mid_window.append(item)
        else:
            item["in_window"] = None

    telemetry_uncertain: list[dict[str, Any]] = []
    if start_dt is not None and end_dt is not None:
        if not policy_snapshots:
            telemetry_uncertain.append(
                {
                    "kind": "uncertain",
                    "reason": "missing_policy_snapshots",
                    "start_utc": _fmt_utc(start_dt),
                    "end_utc": _fmt_utc(end_dt),
                    "source": "telemetry_check",
                    "affected_repositories": ["*"],
                    "detail": "No policy snapshots supplied for observation window.",
                }
            )
        if not platform_evidence:
            telemetry_uncertain.append(
                {
                    "kind": "uncertain",
                    "reason": "missing_platform_evidence",
                    "start_utc": _fmt_utc(start_dt),
                    "end_utc": _fmt_utc(end_dt),
                    "source": "telemetry_check",
                    "affected_repositories": ["*"],
                    "detail": "No platform review evidence supplied for observation window.",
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
        window_events = [e for e in plat_events if start_dt <= e["ts"] < end_dt]
        cut_points = sorted({_parse_utc(it["timestamp_utc"], "cut") for it in strictly_mid_window})
        boundaries = [start_dt] + cut_points + [end_dt]
        for seg_idx in range(len(boundaries) - 1):
            seg_s, seg_e = boundaries[seg_idx], boundaries[seg_idx + 1]
            seg_events = [e for e in window_events if seg_s <= e["ts"] < seg_e]
            triggering = [
                it["intervention_id"]
                for it in in_window_interventions
                if _parse_utc(it["timestamp_utc"], "trig") == seg_s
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
                    **_summarize_segment_events(seg_events),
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
            "mid_window_intervention_count": len(strictly_mid_window),
            "window_segmented": len(segments) > 1,
        },
        "sources_ingested": {
            "policy_snapshots": len(policy_snapshots or []),
            "workflow_revisions": len(workflow_revisions or []),
            "toolkit_versions": len(toolkit_versions or []),
            "platform_evidence_records": len(platform_evidence or []),
        },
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
    return history


def verify_history_manifest(doc: Any) -> dict[str, Any]:
    """Verify schema version, required structure, invariants, and self-consistent history_digest."""
    mapping = _require_dict(doc, "history")
    if not _is_int(mapping.get("schema_version")) or mapping.get("schema_version") != SCHEMA_VERSION:
        raise HistoryError(f"history.schema_version must be {SCHEMA_VERSION}")
    if mapping.get("record_kind") != HISTORY_KIND:
        raise HistoryError("history.record_kind must be 'intervention_history'")
    if mapping.get("manual_diary_required") is not False:
        raise HistoryError("history.manual_diary_required must be false")
    if mapping.get("operational_failures_separated_from_quality") is not True:
        raise HistoryError("history.operational_failures_separated_from_quality must be true")
    summary = _require_dict(mapping.get("summary"), "history.summary")
    if not _is_int(summary.get("total_interventions")) or summary["total_interventions"] < 0:
        raise HistoryError("history.summary.total_interventions must be a non-negative integer")
    _require_dict(mapping.get("window"), "history.window")
    for list_key in ("interventions", "operational_incidents", "uncertain_intervals", "segments"):
        if not isinstance(mapping.get(list_key), list):
            raise HistoryError(f"history.{list_key} must be a JSON array")
    claimed = mapping.get("history_digest")
    if not isinstance(claimed, str) or len(claimed) != 12:
        raise HistoryError("history.history_digest is missing or malformed")
    payload = {k: v for k, v in mapping.items() if k != "history_digest"}
    if _canonical_digest(payload) != claimed:
        raise HistoryError("history_digest integrity check failed")
    serialized = json.dumps(payload, sort_keys=True)
    if OP._has_privacy_leak(serialized):
        raise HistoryError("history contains sensitive token, path, or session identifier")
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
        "| Segment | Start (UTC) | End (UTC) | Quality n | Median exchanges | Operational incidents | Uncertain |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for seg in history["segments"]:
        rq = seg["reviewer_quality"]
        oi = seg["operational_incidents"]
        lines.append(
            f"| {seg['segment_index']} | `{seg['start_utc']}` | `{seg['end_utc']}` | {rq['denominator']} | {rq['median_exchanges']} | {oi['total']} | `{seg['has_uncertain_interval']}` |"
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
