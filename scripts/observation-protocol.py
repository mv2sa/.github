#!/usr/bin/env python3
"""Versioned 30-day observation protocol, day-zero baseline, and report (item 3.7).

Implements mv2sa/.github#61 item 3.7:
- Validates the versioned pre-day-zero protocol (`policy/observation-protocol.json`)
  and optionally cross-checks enrolled repositories against `policy/catalog.json`.
- Generates a frozen day-zero baseline manifest with exact UTC boundaries
  (`[day_zero_utc, day_zero_utc + 30 days)`) while tracking pre-day-zero
  prerequisites (1.7, 2.7, 2.8) and keeping historical feasibility data separate.
- Generates a 30-day observation report over sanitized PR delivery records
  (including `scripts/delivery-baseline.py` v1 JSON/JSONL records), evaluating
  eligible starts, exclusions, matching strata, completeness, sample size,
  censoring, primary exchange metrics (aligned with 3.1), 7/30/90-day follow-up
  maturity, quality safeguards, and inconclusive criteria.

Strictly read-only and offline: never calls GitHub, never mutates repository
settings or policy, never emits raw PR/comment text, local paths, tokens, or
session IDs, and never coerces missing or immature data to 0 or false.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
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


RP = _load_sibling("_mv2sa_resolve_policy_for_observation", "resolve-policy.py")
DR = RP.DR
INV = DR.INV
EXCHANGE = _load_sibling("_mv2sa_observation_exchange", "observation-exchange.py")
BASE = _load_sibling("_mv2sa_observation_delivery_baseline", "delivery-baseline.py")

SCHEMA_VERSION = 1
BASELINE_KIND = "observation_baseline"
REPORT_KIND = "observation_report"
COLLECTION_COMMENT_EVIDENCE_TRUST_VERSION = 2
UNKNOWN = "unknown"

SEMVER_RE = re.compile(r"^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[A-Za-z0-9.-]+)?$")
ISSUE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]+#[1-9]\d*$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
ID_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,80}$")
COHORT_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:#/+ -]{0,99}$")
REVIEWER_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/\[\]-]{0,79}$")

TOKEN_LEAK_RE = re.compile(
    r"(?:\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,})\b|\bBearer\s+[A-Za-z0-9._~+/=-]{16,})"
)
PATH_LEAK_RE = re.compile(r"(?:/Users/|/home/|[A-Za-z]:\\)[^\s\"']+")
SESSION_LEAK_RE = re.compile(r"\b(?:ses|msg)_[A-Za-z0-9_-]{8,}\b")

ALLOWED_PROTOCOL_STATUSES = frozenset({"pre_day_zero", "frozen"})
ALLOWED_BOUNDARY_SEMANTICS = frozenset({"half_open_utc"})
ALLOWED_START_RULES = frozenset({"ready_for_review_or_created_at_utc", "created_at_utc"})
ALLOWED_SCOPE_BUCKETS = frozenset({"small", "medium", "large", UNKNOWN})
ALLOWED_RISK_TIERS = frozenset({"low", "standard", "high", UNKNOWN})
REQUIRED_FOLLOW_UP_WINDOWS = (7, 30, 90)
DRAFT_UNKNOWN_REASONS = frozenset({"draft_without_agent_telemetry", "draft_idle"})
NON_SUBSTANTIVE_EVENT_CLASSES = (
    "repeat_without_fix",
    "duplicate_event",
    "infrastructure_retry",
    "fallback_reroute",
)

PROTOCOL_TOP_KEYS = frozenset(
    {
        "schema_version",
        "protocol_id",
        "protocol_version",
        "status",
        "parent_issue",
        "tracking_issue",
        "coordinated_issues",
        "pre_day_zero_prerequisites",
        "window",
        "enrolled_repositories",
        "eligible_starts",
        "exclusions",
        "matching",
        "completeness_and_sample_size",
        "censoring",
        "primary_exchange_metric",
        "hypothesis",
        "quality_safeguards",
        "inconclusive_criteria",
    }
)

EXCLUSION_CODES = frozenset(
    {
        "unenrolled_repository",
        "non_primary_exchange_cohort",
        "historical_feasibility",
        "post_window",
        "draft_never_ready",
        "bot_authored",
        "non_default_base",
        "trivial_zero_diff",
        "pilot_or_synthetic",
        "compromised_pair",
    }
)

INCONCLUSIVE_CODES = frozenset(
    {
        "window_incomplete",
        "insufficient_sample_size",
        "completeness_below_threshold",
        "attribution_below_threshold",
        "excessive_attrition_or_censoring",
        "unexplained_mode_discrepancies",
        "unverified_prerequisites",
        "safeguard_breach",
    }
)


class ProtocolError(ValueError):
    """Raised when an observation protocol, baseline, or input violates the contract."""


def _canonical_digest(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:12]


def _has_privacy_leak(text: str) -> bool:
    return bool(TOKEN_LEAK_RE.search(text) or PATH_LEAK_RE.search(text) or SESSION_LEAK_RE.search(text))


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _read_json(path: str, label: str) -> Any:
    raw_text = DR._read_input_text(path)
    try:
        return DR._decode_json_no_duplicates(raw_text, label=label)
    except DR.DuplicateKeyError as exc:
        raise ProtocolError(f"{label} contains a duplicate JSON key") from exc
    except Exception as exc:
        raise ProtocolError(f"{label} is not valid JSON") from exc


def _read_records_bundle(path: str, label: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Read sanitized PR records (and optional envelope historical_records) from JSON or JSONL."""
    raw_text = DR._read_input_text(path)
    stripped = raw_text.strip()
    if not stripped:
        return [], []

    if stripped[0] in "[{":
        try:
            data = DR._decode_json_no_duplicates(stripped, label=label)
        except DR.DuplicateKeyError as exc:
            raise ProtocolError(f"{label} contains a duplicate JSON key") from exc
        except Exception:
            data = None
        if data is not None:
            historical: list[dict[str, Any]] = []
            if isinstance(data, list):
                records = data
            elif isinstance(data, dict):
                if "records" in data:
                    if not isinstance(data["records"], list):
                        raise ProtocolError(f"{label}.records must be a JSON array")
                    records = data["records"]
                elif "prs" in data:
                    if not isinstance(data["prs"], list):
                        raise ProtocolError(f"{label}.prs must be a JSON array")
                    records = data["prs"]
                elif data.get("record_kind") == "delivery_baseline" or "pr_number" in data:
                    records = [data]
                else:
                    raise ProtocolError(f"{label} JSON object must contain a 'records' or 'prs' list")
                if "historical_records" in data:
                    if not isinstance(data["historical_records"], list):
                        raise ProtocolError(f"{label}.historical_records must be a JSON array")
                    historical = data["historical_records"]
            else:
                raise ProtocolError(f"{label} must be a JSON array, envelope object, or JSONL")
            for idx, item in enumerate(records):
                if not isinstance(item, dict):
                    raise ProtocolError(f"{label}[{idx}] must be a JSON object")
            for idx, item in enumerate(historical):
                if not isinstance(item, dict):
                    raise ProtocolError(f"{label}.historical_records[{idx}] must be a JSON object")
            return records, historical

    records = []
    for line_no, line in enumerate(raw_text.splitlines(), start=1):
        entry = line.strip()
        if not entry:
            continue
        try:
            obj = DR._decode_json_no_duplicates(entry, label=f"{label}:{line_no}")
        except DR.DuplicateKeyError as exc:
            raise ProtocolError(f"{label}:{line_no} contains a duplicate JSON key") from exc
        except Exception as exc:
            raise ProtocolError(f"{label}:{line_no} is not valid JSON") from exc
        if not isinstance(obj, dict):
            raise ProtocolError(f"{label}:{line_no} must be a JSON object")
        records.append(obj)
    return records, []


def _read_records_file(path: str, label: str) -> list[dict[str, Any]]:
    """Read sanitized PR records from JSON array, envelope object, or JSONL."""
    records, _ = _read_records_bundle(path, label)
    return records


def _require_dict(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ProtocolError(f"{path} must be a JSON object")
    return value


def _require_list(value: Any, path: str, *, min_len: int = 0) -> list[Any]:
    if not isinstance(value, list) or len(value) < min_len:
        raise ProtocolError(f"{path} must be a JSON array with at least {min_len} item(s)")
    return value


def _require_bool(value: Any, path: str) -> bool:
    if not isinstance(value, bool):
        raise ProtocolError(f"{path} must be a boolean")
    return value


def _optional_bool(value: Any, path: str, *, default: bool) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ProtocolError(f"{path} must be a boolean")
    return value


def _require_int(value: Any, path: str, *, min_val: int = 0) -> int:
    if not _is_int(value) or value < min_val:
        raise ProtocolError(f"{path} must be an integer >= {min_val}")
    return value


def _optional_non_neg_int(value: Any, path: str) -> int | None:
    if value is None:
        return None
    if not _is_int(value) or value < 0:
        raise ProtocolError(f"{path} must be a non-negative integer or null")
    return value


def _optional_pos_int(value: Any, path: str) -> int | None:
    if value is None:
        return None
    if not _is_int(value) or value < 1:
        raise ProtocolError(f"{path} must be a positive integer or null")
    return value


def _require_rate(value: Any, path: str, *, allow_zero: bool = False) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value):
        raise ProtocolError(f"{path} must be a finite number")
    num = float(value)
    if (num < 0.0 if allow_zero else num <= 0.0) or num > 1.0:
        raise ProtocolError(f"{path} must be within (0, 1]" if not allow_zero else f"{path} must be within [0, 1]")
    return num


def _require_str(value: Any, path: str, *, max_len: int = 400) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > max_len
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        raise ProtocolError(f"{path} must be a non-empty printable string")
    if _has_privacy_leak(value):
        raise ProtocolError(f"{path} contains sensitive token, path, or session identifier")
    return value


def _require_str_list(value: Any, path: str, *, max_len: int = 200) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ProtocolError(f"{path} must be a JSON array of strings")
    out: list[str] = []
    for idx, item in enumerate(value):
        out.append(_require_str(item, f"{path}[{idx}]", max_len=max_len))
    return out


def _require_safe_token(value: Any, path: str, *, max_len: int = 100) -> str:
    text = _require_str(value, path, max_len=max_len)
    if not COHORT_TOKEN_RE.fullmatch(text):
        raise ProtocolError(f"{path} contains unsupported or sensitive characters")
    return text


def _require_reviewer_token(value: Any, path: str, *, max_len: int = 80) -> str:
    text = _require_str(value, path, max_len=max_len)
    if not REVIEWER_TOKEN_RE.fullmatch(text):
        raise ProtocolError(f"{path} must be a valid reviewer identifier")
    return text


def _require_repo_slug(value: Any, path: str) -> str:
    if (
        not isinstance(value, str)
        or not INV.REPO_SLUG_RE.fullmatch(value)
        or value.endswith(("/.", "/.."))
        or "/.." in value
        or _has_privacy_leak(value)
    ):
        raise ProtocolError(f"{path} must be a valid <owner>/<repo> slug")
    return value


def _parse_utc_ts(value: Any, path: str) -> datetime:
    text = _require_str(value, path, max_len=64)
    raw = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ProtocolError(f"{path} must be an ISO-8601 UTC timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise ProtocolError(f"{path} must be an ISO-8601 timestamp in UTC")
    return parsed.astimezone(timezone.utc)


def _fmt_utc_ts(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _reject_unknown_keys(mapping: dict[str, Any], allowed: frozenset[str], path: str) -> None:
    if any(key not in allowed for key in mapping):
        raise ProtocolError(f"{path} contains unsupported key(s)")


def _require_keys(mapping: dict[str, Any], required: frozenset[str], path: str) -> None:
    missing = sorted(required - set(mapping))
    if missing:
        raise ProtocolError(f"{path} is missing required key(s): {', '.join(missing)}")


def validate_protocol(raw: Any, *, catalog: dict[str, Any] | None = None) -> dict[str, Any]:
    """Validate an observation protocol document and return its normalized copy."""
    doc = _require_dict(raw, "protocol")
    _reject_unknown_keys(doc, PROTOCOL_TOP_KEYS, "protocol")
    _require_keys(doc, PROTOCOL_TOP_KEYS, "protocol")

    if not _is_int(doc["schema_version"]) or doc["schema_version"] != SCHEMA_VERSION:
        raise ProtocolError(f"protocol.schema_version must be {SCHEMA_VERSION}")
    protocol_id = _require_str(doc["protocol_id"], "protocol.protocol_id", max_len=80)
    if not ID_TOKEN_RE.fullmatch(protocol_id):
        raise ProtocolError("protocol.protocol_id contains invalid characters")
    protocol_version = _require_str(doc["protocol_version"], "protocol.protocol_version", max_len=40)
    if not SEMVER_RE.fullmatch(protocol_version):
        raise ProtocolError("protocol.protocol_version must be a semantic version (e.g. 1.0.0)")
    status = _require_str(doc["status"], "protocol.status", max_len=32)
    if status not in ALLOWED_PROTOCOL_STATUSES:
        raise ProtocolError(f"protocol.status must be one of {sorted(ALLOWED_PROTOCOL_STATUSES)}")

    for issue_field in ("parent_issue", "tracking_issue"):
        ref = _require_str(doc[issue_field], f"protocol.{issue_field}", max_len=120)
        if not ISSUE_REF_RE.fullmatch(ref):
            raise ProtocolError(f"protocol.{issue_field} must be an <owner>/<repo>#<number> reference")

    coord_issues = _require_list(doc["coordinated_issues"], "protocol.coordinated_issues", min_len=1)
    for idx, ref in enumerate(coord_issues):
        val = _require_str(ref, f"protocol.coordinated_issues[{idx}]", max_len=120)
        if not ISSUE_REF_RE.fullmatch(val):
            raise ProtocolError(f"protocol.coordinated_issues[{idx}] must be an <owner>/<repo>#<number> reference")

    # Pre-day-zero prerequisites
    prereqs = _require_list(doc["pre_day_zero_prerequisites"], "protocol.pre_day_zero_prerequisites", min_len=1)
    seen_prereqs: set[str] = set()
    for idx, entry in enumerate(prereqs):
        item = _require_dict(entry, f"protocol.pre_day_zero_prerequisites[{idx}]")
        _reject_unknown_keys(item, frozenset({"id", "issue", "description"}), f"protocol.pre_day_zero_prerequisites[{idx}]")
        _require_keys(item, frozenset({"id", "issue", "description"}), f"protocol.pre_day_zero_prerequisites[{idx}]")
        pid = _require_str(item["id"], f"protocol.pre_day_zero_prerequisites[{idx}].id", max_len=32)
        if not ID_TOKEN_RE.fullmatch(pid):
            raise ProtocolError(f"protocol.pre_day_zero_prerequisites[{idx}].id contains invalid characters")
        if pid in seen_prereqs:
            raise ProtocolError("protocol.pre_day_zero_prerequisites contains a duplicate prerequisite id")
        seen_prereqs.add(pid)
        issue_ref = _require_str(item["issue"], f"protocol.pre_day_zero_prerequisites[{idx}].issue", max_len=120)
        if not ISSUE_REF_RE.fullmatch(issue_ref):
            raise ProtocolError(f"protocol.pre_day_zero_prerequisites[{idx}].issue must be an issue reference")
        _require_str(item["description"], f"protocol.pre_day_zero_prerequisites[{idx}].description")

    # Window definition
    window = _require_dict(doc["window"], "protocol.window")
    window_keys = frozenset(
        {
            "duration_days",
            "timezone",
            "boundary_semantics",
            "eligible_start_timestamp_rule",
            "day_zero_utc",
            "require_complete_days",
            "follow_up_windows_days",
        }
    )
    _reject_unknown_keys(window, window_keys, "protocol.window")
    _require_keys(window, window_keys, "protocol.window")
    duration_days = _require_int(window["duration_days"], "protocol.window.duration_days", min_val=1)
    if duration_days != 30:
        raise ProtocolError("protocol.window.duration_days must be 30 for the 30-day observation protocol")
    if _require_str(window["timezone"], "protocol.window.timezone", max_len=16) != "UTC":
        raise ProtocolError("protocol.window.timezone must be 'UTC'")
    if _require_str(window["boundary_semantics"], "protocol.window.boundary_semantics", max_len=32) not in ALLOWED_BOUNDARY_SEMANTICS:
        raise ProtocolError("protocol.window.boundary_semantics must be 'half_open_utc'")
    if _require_str(window["eligible_start_timestamp_rule"], "protocol.window.eligible_start_timestamp_rule", max_len=64) not in ALLOWED_START_RULES:
        raise ProtocolError("protocol.window.eligible_start_timestamp_rule is unsupported")
    if window["day_zero_utc"] is not None:
        _parse_utc_ts(window["day_zero_utc"], "protocol.window.day_zero_utc")
    if _require_bool(window["require_complete_days"], "protocol.window.require_complete_days") is not True:
        raise ProtocolError("protocol.window.require_complete_days must be true")
    follow_ups = _require_list(window["follow_up_windows_days"], "protocol.window.follow_up_windows_days", min_len=3)
    follow_up_ints = tuple(_require_int(d, f"protocol.window.follow_up_windows_days[{i}]", min_val=1) for i, d in enumerate(follow_ups))
    if follow_up_ints != REQUIRED_FOLLOW_UP_WINDOWS:
        raise ProtocolError("protocol.window.follow_up_windows_days must be [7, 30, 90]")

    # Enrolled repositories
    enrolled = _require_dict(doc["enrolled_repositories"], "protocol.enrolled_repositories")
    enrolled_keys = frozenset(
        {"catalog_ref", "implicit_enrollment", "excluded_categories", "private_overlay_allowed", "repositories"}
    )
    _reject_unknown_keys(enrolled, enrolled_keys, "protocol.enrolled_repositories")
    _require_keys(enrolled, enrolled_keys, "protocol.enrolled_repositories")
    _require_str(enrolled["catalog_ref"], "protocol.enrolled_repositories.catalog_ref", max_len=200)
    if _require_bool(enrolled["implicit_enrollment"], "protocol.enrolled_repositories.implicit_enrollment") is not False:
        raise ProtocolError("protocol.enrolled_repositories.implicit_enrollment must be false")
    excluded_cats_raw = _require_list(enrolled["excluded_categories"], "protocol.enrolled_repositories.excluded_categories", min_len=1)
    excluded_cats = [
        _require_str(c, f"protocol.enrolled_repositories.excluded_categories[{i}]", max_len=40)
        for i, c in enumerate(excluded_cats_raw)
    ]
    if "retired" not in excluded_cats:
        raise ProtocolError("protocol.enrolled_repositories.excluded_categories must include 'retired'")
    _require_bool(enrolled["private_overlay_allowed"], "protocol.enrolled_repositories.private_overlay_allowed")

    repos_map = _require_dict(enrolled["repositories"], "protocol.enrolled_repositories.repositories")
    if not repos_map:
        raise ProtocolError("protocol.enrolled_repositories.repositories must list at least one repository")
    seen_repos_lower: set[str] = set()
    for slug, entry in repos_map.items():
        _require_repo_slug(slug, "protocol.enrolled_repositories.repositories.<key>")
        low = slug.lower()
        if low in seen_repos_lower:
            raise ProtocolError("protocol.enrolled_repositories.repositories contains duplicate repository key")
        seen_repos_lower.add(low)
        rec = _require_dict(entry, "protocol.enrolled_repositories.repositories.<entry>")
        _reject_unknown_keys(rec, frozenset({"category", "primary_exchange_cohort", "notes"}), "protocol.enrolled_repositories.repositories.<entry>")
        _require_keys(rec, frozenset({"category", "primary_exchange_cohort"}), "protocol.enrolled_repositories.repositories.<entry>")
        cat = _require_str(rec["category"], "protocol.enrolled_repositories.repositories.<entry>.category", max_len=40)
        if cat not in RP.ACTIVE_CATEGORIES or cat in excluded_cats:
            raise ProtocolError("enrolled repository category must be an active, non-excluded category")
        _require_bool(rec["primary_exchange_cohort"], "protocol.enrolled_repositories.repositories.<entry>.primary_exchange_cohort")
        if "notes" in rec:
            _require_str(rec["notes"], "protocol.enrolled_repositories.repositories.<entry>.notes")

    # Validate and cross-check with policy catalog if supplied
    if catalog is not None:
        try:
            RP.materialize_catalog(catalog)
        except RP.CatalogError as exc:
            raise ProtocolError(f"catalog validation failed: {exc}") from exc
        cat_repos = catalog.get("repositories") or {}
        cat_retired = catalog.get("retired_repositories") or {}
        cat_repos_lower = {k.lower(): v for k, v in cat_repos.items()}
        cat_retired_lower = {k.lower() for k in cat_retired}
        for slug, entry in repos_map.items():
            low = slug.lower()
            if low in cat_retired_lower:
                raise ProtocolError("enrolled repository is listed as retired in policy catalog")
            if low not in cat_repos_lower:
                raise ProtocolError("enrolled repository is not listed in active policy catalog")
            cat_entry = cat_repos_lower[low]
            if isinstance(cat_entry, dict) and cat_entry.get("category") != entry["category"]:
                raise ProtocolError("enrolled repository category does not match policy catalog")

    # Eligible starts
    elig = _require_dict(doc["eligible_starts"], "protocol.eligible_starts")
    elig_keys = frozenset(
        {
            "require_enrolled_repository",
            "require_primary_exchange_cohort",
            "require_default_base_branch",
            "require_non_draft_start_in_window",
            "require_non_zero_diff",
            "allowed_author_types",
        }
    )
    _reject_unknown_keys(elig, elig_keys, "protocol.eligible_starts")
    _require_keys(elig, elig_keys, "protocol.eligible_starts")
    for flag in (
        "require_enrolled_repository",
        "require_primary_exchange_cohort",
        "require_default_base_branch",
        "require_non_draft_start_in_window",
        "require_non_zero_diff",
    ):
        _require_bool(elig[flag], f"protocol.eligible_starts.{flag}")
    allowed_authors = _require_list(elig["allowed_author_types"], "protocol.eligible_starts.allowed_author_types", min_len=1)
    for idx, author in enumerate(allowed_authors):
        val = _require_str(author, f"protocol.eligible_starts.allowed_author_types[{idx}]", max_len=40)
        if val == "bot":
            raise ProtocolError("protocol.eligible_starts.allowed_author_types must not include 'bot'")

    # Exclusions
    excl = _require_dict(doc["exclusions"], "protocol.exclusions")
    _reject_unknown_keys(excl, frozenset({"rules", "excluded_labels", "preserve_in_attrition_accounting"}), "protocol.exclusions")
    _require_keys(excl, frozenset({"rules", "excluded_labels", "preserve_in_attrition_accounting"}), "protocol.exclusions")
    rules = _require_list(excl["rules"], "protocol.exclusions.rules", min_len=1)
    seen_excl: set[str] = set()
    for idx, rule in enumerate(rules):
        item = _require_dict(rule, f"protocol.exclusions.rules[{idx}]")
        _reject_unknown_keys(item, frozenset({"code", "description"}), f"protocol.exclusions.rules[{idx}]")
        _require_keys(item, frozenset({"code", "description"}), f"protocol.exclusions.rules[{idx}]")
        code = _require_str(item["code"], f"protocol.exclusions.rules[{idx}].code", max_len=64)
        if code not in EXCLUSION_CODES:
            raise ProtocolError(f"protocol.exclusions.rules[{idx}].code is unsupported")
        if code in seen_excl:
            raise ProtocolError(f"protocol.exclusions.rules[{idx}].code is duplicated")
        seen_excl.add(code)
        _require_str(item["description"], f"protocol.exclusions.rules[{idx}].description")
    if "historical_feasibility" not in seen_excl:
        raise ProtocolError("protocol.exclusions.rules must include 'historical_feasibility'")
    for idx, lbl in enumerate(_require_list(excl["excluded_labels"], "protocol.exclusions.excluded_labels")):
        _require_str(lbl, f"protocol.exclusions.excluded_labels[{idx}]", max_len=80)
    if _require_bool(excl["preserve_in_attrition_accounting"], "protocol.exclusions.preserve_in_attrition_accounting") is not True:
        raise ProtocolError("protocol.exclusions.preserve_in_attrition_accounting must be true")

    # Matching
    matching = _require_dict(doc["matching"], "protocol.matching")
    matching_keys = frozenset(
        {
            "revision_key",
            "require_same_revision_for_pairs",
            "scope_buckets",
            "scope_line_thresholds",
            "risk_tiers",
            "high_risk_labels",
            "high_risk_path_prefixes",
            "cohort_dimensions",
            "treat_alias_changes_as_new_cohort",
        }
    )
    _reject_unknown_keys(matching, matching_keys, "protocol.matching")
    _require_keys(matching, matching_keys, "protocol.matching")
    if _require_str(matching["revision_key"], "protocol.matching.revision_key", max_len=40) != "exact_head_sha":
        raise ProtocolError("protocol.matching.revision_key must be 'exact_head_sha'")
    _require_bool(matching["require_same_revision_for_pairs"], "protocol.matching.require_same_revision_for_pairs")
    scope_buckets = _require_dict(matching["scope_buckets"], "protocol.matching.scope_buckets")
    if set(scope_buckets) != {"small", "medium", "large"}:
        raise ProtocolError("protocol.matching.scope_buckets must define exactly small, medium, and large")
    for bucket, labels in scope_buckets.items():
        for idx, lbl in enumerate(_require_list(labels, f"protocol.matching.scope_buckets.{bucket}", min_len=1)):
            _require_str(lbl, f"protocol.matching.scope_buckets.{bucket}[{idx}]", max_len=40)
    thresholds = _require_dict(matching["scope_line_thresholds"], "protocol.matching.scope_line_thresholds")
    _reject_unknown_keys(thresholds, frozenset({"small_max_lines", "medium_max_lines"}), "protocol.matching.scope_line_thresholds")
    _require_keys(thresholds, frozenset({"small_max_lines", "medium_max_lines"}), "protocol.matching.scope_line_thresholds")
    small_max = _require_int(thresholds["small_max_lines"], "protocol.matching.scope_line_thresholds.small_max_lines", min_val=1)
    med_max = _require_int(thresholds["medium_max_lines"], "protocol.matching.scope_line_thresholds.medium_max_lines", min_val=small_max + 1)
    if med_max <= small_max:
        raise ProtocolError("medium_max_lines must be greater than small_max_lines")
    risk_tiers = _require_dict(matching["risk_tiers"], "protocol.matching.risk_tiers")
    if set(risk_tiers) != {"low", "standard", "high"}:
        raise ProtocolError("protocol.matching.risk_tiers must define exactly low, standard, and high")
    for tier, info in risk_tiers.items():
        t_obj = _require_dict(info, f"protocol.matching.risk_tiers.{tier}")
        _reject_unknown_keys(t_obj, frozenset({"description"}), f"protocol.matching.risk_tiers.{tier}")
        _require_keys(t_obj, frozenset({"description"}), f"protocol.matching.risk_tiers.{tier}")
        _require_str(t_obj["description"], f"protocol.matching.risk_tiers.{tier}.description")
    for idx, lbl in enumerate(_require_list(matching["high_risk_labels"], "protocol.matching.high_risk_labels")):
        _require_str(lbl, f"protocol.matching.high_risk_labels[{idx}]", max_len=80)
    for idx, pfx in enumerate(_require_list(matching["high_risk_path_prefixes"], "protocol.matching.high_risk_path_prefixes")):
        _require_str(pfx, f"protocol.matching.high_risk_path_prefixes[{idx}]", max_len=120)
    dims = _require_list(matching["cohort_dimensions"], "protocol.matching.cohort_dimensions", min_len=1)
    for idx, dim in enumerate(dims):
        _require_str(dim, f"protocol.matching.cohort_dimensions[{idx}]", max_len=64)
    _require_bool(matching["treat_alias_changes_as_new_cohort"], "protocol.matching.treat_alias_changes_as_new_cohort")

    # Completeness and sample size
    comp = _require_dict(doc["completeness_and_sample_size"], "protocol.completeness_and_sample_size")
    comp_keys = frozenset(
        {
            "min_record_completeness_rate",
            "min_reviewer_attribution_rate",
            "min_same_revision_pair_rate",
            "min_eligible_starts_total",
            "exploratory_target_range",
            "min_eligible_starts_per_cohort",
            "max_attrition_rate",
            "missing_coverage_stays_incomplete",
        }
    )
    _reject_unknown_keys(comp, comp_keys, "protocol.completeness_and_sample_size")
    _require_keys(comp, comp_keys, "protocol.completeness_and_sample_size")
    _require_rate(comp["min_record_completeness_rate"], "protocol.completeness_and_sample_size.min_record_completeness_rate")
    _require_rate(comp["min_reviewer_attribution_rate"], "protocol.completeness_and_sample_size.min_reviewer_attribution_rate")
    _require_rate(comp["min_same_revision_pair_rate"], "protocol.completeness_and_sample_size.min_same_revision_pair_rate")
    min_total = _require_int(comp["min_eligible_starts_total"], "protocol.completeness_and_sample_size.min_eligible_starts_total", min_val=1)
    target_range = _require_list(comp["exploratory_target_range"], "protocol.completeness_and_sample_size.exploratory_target_range", min_len=2)
    if len(target_range) != 2:
        raise ProtocolError("protocol.completeness_and_sample_size.exploratory_target_range must have 2 elements")
    low_t = _require_int(target_range[0], "protocol.completeness_and_sample_size.exploratory_target_range[0]", min_val=1)
    high_t = _require_int(target_range[1], "protocol.completeness_and_sample_size.exploratory_target_range[1]", min_val=low_t)
    if min_total > high_t:
        raise ProtocolError("min_eligible_starts_total cannot exceed exploratory_target_range upper bound")
    _require_int(comp["min_eligible_starts_per_cohort"], "protocol.completeness_and_sample_size.min_eligible_starts_per_cohort", min_val=1)
    _require_rate(comp["max_attrition_rate"], "protocol.completeness_and_sample_size.max_attrition_rate")
    if _require_bool(comp["missing_coverage_stays_incomplete"], "protocol.completeness_and_sample_size.missing_coverage_stays_incomplete") is not True:
        raise ProtocolError("protocol.completeness_and_sample_size.missing_coverage_stays_incomplete must be true")

    # Censoring
    cens = _require_dict(doc["censoring"], "protocol.censoring")
    cens_keys = frozenset(
        {
            "open_at_window_close",
            "closed_without_merge_before_clean",
            "convergence_cap_rounds",
            "keep_immature_follow_up_windows_open",
            "never_coerce_immature_to_zero",
        }
    )
    _reject_unknown_keys(cens, cens_keys, "protocol.censoring")
    _require_keys(cens, cens_keys, "protocol.censoring")
    if _require_str(cens["open_at_window_close"], "protocol.censoring.open_at_window_close", max_len=64) != "right_censored_in_denominator":
        raise ProtocolError("protocol.censoring.open_at_window_close must be 'right_censored_in_denominator'")
    if _require_str(cens["closed_without_merge_before_clean"], "protocol.censoring.closed_without_merge_before_clean", max_len=64) != "distinct_non_clean_outcome":
        raise ProtocolError("protocol.censoring.closed_without_merge_before_clean must be 'distinct_non_clean_outcome'")
    _require_int(cens["convergence_cap_rounds"], "protocol.censoring.convergence_cap_rounds", min_val=1)
    if _require_bool(cens["keep_immature_follow_up_windows_open"], "protocol.censoring.keep_immature_follow_up_windows_open") is not True:
        raise ProtocolError("protocol.censoring.keep_immature_follow_up_windows_open must be true")
    if _require_bool(cens["never_coerce_immature_to_zero"], "protocol.censoring.never_coerce_immature_to_zero") is not True:
        raise ProtocolError("protocol.censoring.never_coerce_immature_to_zero must be true")

    # Primary exchange metric
    metric = _require_dict(doc["primary_exchange_metric"], "protocol.primary_exchange_metric")
    metric_keys = frozenset(
        {
            "metric_id",
            "coordinated_item",
            "definition",
            "first_pass_clean_exchanges",
            "excluded_event_classes",
            "preserve_first_clean_history",
            "invalidate_final_coverage_on_uncovered_change",
            "reported_statistics",
        }
    )
    _reject_unknown_keys(metric, metric_keys, "protocol.primary_exchange_metric")
    _require_keys(metric, metric_keys, "protocol.primary_exchange_metric")
    metric_id = _require_str(metric["metric_id"], "protocol.primary_exchange_metric.metric_id", max_len=80)
    if not ID_TOKEN_RE.fullmatch(metric_id):
        raise ProtocolError("protocol.primary_exchange_metric.metric_id contains invalid characters")
    _require_str(metric["coordinated_item"], "protocol.primary_exchange_metric.coordinated_item", max_len=20)
    _require_str(metric["definition"], "protocol.primary_exchange_metric.definition")
    if not _is_int(metric["first_pass_clean_exchanges"]) or metric["first_pass_clean_exchanges"] != 0:
        raise ProtocolError("protocol.primary_exchange_metric.first_pass_clean_exchanges must be 0")
    excl_classes = _require_list(metric["excluded_event_classes"], "protocol.primary_exchange_metric.excluded_event_classes", min_len=1)
    for idx, cls in enumerate(excl_classes):
        _require_str(cls, f"protocol.primary_exchange_metric.excluded_event_classes[{idx}]", max_len=64)
    if _require_bool(metric["preserve_first_clean_history"], "protocol.primary_exchange_metric.preserve_first_clean_history") is not True:
        raise ProtocolError("protocol.primary_exchange_metric.preserve_first_clean_history must be true")
    if _require_bool(metric["invalidate_final_coverage_on_uncovered_change"], "protocol.primary_exchange_metric.invalidate_final_coverage_on_uncovered_change") is not True:
        raise ProtocolError("protocol.primary_exchange_metric.invalidate_final_coverage_on_uncovered_change must be true")
    for idx, stat in enumerate(_require_list(metric["reported_statistics"], "protocol.primary_exchange_metric.reported_statistics", min_len=1)):
        _require_str(stat, f"protocol.primary_exchange_metric.reported_statistics[{idx}]", max_len=64)

    # Hypothesis
    hyp = _require_dict(doc["hypothesis"], "protocol.hypothesis")
    hyp_keys = frozenset(
        {
            "id",
            "statement",
            "target_relative_reduction",
            "status",
            "requires_prospective_baseline_readiness",
            "historical_data_role",
        }
    )
    _reject_unknown_keys(hyp, hyp_keys, "protocol.hypothesis")
    _require_keys(hyp, hyp_keys, "protocol.hypothesis")
    hyp_id = _require_str(hyp["id"], "protocol.hypothesis.id", max_len=80)
    if not ID_TOKEN_RE.fullmatch(hyp_id):
        raise ProtocolError("protocol.hypothesis.id contains invalid characters")
    _require_str(hyp["statement"], "protocol.hypothesis.statement")
    _require_rate(hyp["target_relative_reduction"], "protocol.hypothesis.target_relative_reduction")
    if _require_str(hyp["status"], "protocol.hypothesis.status", max_len=40) != "hypothesis_untested":
        raise ProtocolError("protocol.hypothesis.status must be 'hypothesis_untested'")
    if _require_bool(hyp["requires_prospective_baseline_readiness"], "protocol.hypothesis.requires_prospective_baseline_readiness") is not True:
        raise ProtocolError("protocol.hypothesis.requires_prospective_baseline_readiness must be true")
    if _require_str(hyp["historical_data_role"], "protocol.hypothesis.historical_data_role", max_len=40) != "feasibility_only":
        raise ProtocolError("protocol.hypothesis.historical_data_role must be 'feasibility_only'")

    # Quality safeguards
    safe = _require_dict(doc["quality_safeguards"], "protocol.quality_safeguards")
    safe_keys = frozenset(
        {
            "no_coverage_decline",
            "no_escape_increase",
            "preserve_convergence_checkpoint_rounds",
            "preserve_required_checks_and_gates",
            "require_zero_unexplained_mode_discrepancies",
            "separate_operational_failures_from_reviewer_quality",
            "missing_coverage_stays_incomplete",
        }
    )
    _reject_unknown_keys(safe, safe_keys, "protocol.quality_safeguards")
    _require_keys(safe, safe_keys, "protocol.quality_safeguards")
    for flag in (
        "no_coverage_decline",
        "no_escape_increase",
        "preserve_required_checks_and_gates",
        "require_zero_unexplained_mode_discrepancies",
        "separate_operational_failures_from_reviewer_quality",
        "missing_coverage_stays_incomplete",
    ):
        if _require_bool(safe[flag], f"protocol.quality_safeguards.{flag}") is not True:
            raise ProtocolError(f"protocol.quality_safeguards.{flag} must be true")
    _require_int(safe["preserve_convergence_checkpoint_rounds"], "protocol.quality_safeguards.preserve_convergence_checkpoint_rounds", min_val=1)

    # Inconclusive criteria
    inconc = _require_list(doc["inconclusive_criteria"], "protocol.inconclusive_criteria", min_len=1)
    seen_inconc: set[str] = set()
    for idx, entry in enumerate(inconc):
        item = _require_dict(entry, f"protocol.inconclusive_criteria[{idx}]")
        _reject_unknown_keys(item, frozenset({"code", "description"}), f"protocol.inconclusive_criteria[{idx}]")
        _require_keys(item, frozenset({"code", "description"}), f"protocol.inconclusive_criteria[{idx}]")
        code = _require_str(item["code"], f"protocol.inconclusive_criteria[{idx}].code", max_len=64)
        if code not in INCONCLUSIVE_CODES:
            raise ProtocolError(f"protocol.inconclusive_criteria[{idx}].code is unsupported")
        if code in seen_inconc:
            raise ProtocolError(f"protocol.inconclusive_criteria[{idx}].code is duplicated")
        seen_inconc.add(code)
        _require_str(item["description"], f"protocol.inconclusive_criteria[{idx}].description")
    for required_code in ("window_incomplete", "insufficient_sample_size", "completeness_below_threshold"):
        if required_code not in seen_inconc:
            raise ProtocolError(f"protocol.inconclusive_criteria must include '{required_code}'")

    return doc


def _evaluate_prerequisites(
    protocol: dict[str, Any], prerequisites_status: dict[str, Any] | None
) -> tuple[bool, list[dict[str, Any]], list[dict[str, Any]]]:
    prereq_input = prerequisites_status or {}
    if not isinstance(prereq_input, dict):
        raise ProtocolError("prerequisites must be a JSON object")
    verified_prereqs: list[dict[str, Any]] = []
    unverified_prereqs: list[dict[str, Any]] = []
    for req in protocol["pre_day_zero_prerequisites"]:
        pid = req["id"]
        entry = prereq_input.get(pid)
        is_verified = False
        evidence_ref = None
        if isinstance(entry, bool):
            is_verified = entry
        elif isinstance(entry, dict):
            if "verified" in entry and not isinstance(entry["verified"], bool):
                raise ProtocolError(f"prerequisites.{pid}.verified must be a boolean")
            is_verified = entry.get("verified") is True
            if entry.get("evidence_ref") is not None:
                evidence_ref = _require_str(entry["evidence_ref"], f"prerequisites.{pid}.evidence_ref", max_len=160)
        elif entry is not None:
            raise ProtocolError(f"prerequisites.{pid} must be a boolean or JSON object")
        record = {
            "id": pid,
            "issue": req["issue"],
            "verified": is_verified,
            "evidence_ref": evidence_ref,
        }
        if is_verified:
            verified_prereqs.append(record)
        else:
            unverified_prereqs.append(record)
    return len(unverified_prereqs) == 0, verified_prereqs, unverified_prereqs


def _infer_scope_bucket(labels: list[str], total_lines: int | None, matching_cfg: dict[str, Any]) -> str:
    label_set = set(labels)
    for bucket, bucket_labels in matching_cfg["scope_buckets"].items():
        if any(lbl in label_set for lbl in bucket_labels):
            return bucket
    if total_lines is None:
        return UNKNOWN
    thresholds = matching_cfg["scope_line_thresholds"]
    if total_lines <= thresholds["small_max_lines"]:
        return "small"
    if total_lines <= thresholds["medium_max_lines"]:
        return "medium"
    return "large"


def _infer_risk_tier(
    labels: list[str],
    changed_paths: list[str] | None,
    docs_or_tests_only: bool | None,
    matching_cfg: dict[str, Any],
) -> str:
    label_set = set(labels)
    if any(lbl in label_set for lbl in matching_cfg["high_risk_labels"]):
        return "high"
    if changed_paths:
        prefixes = tuple(matching_cfg["high_risk_path_prefixes"])
        if any(path.startswith(prefixes) for path in changed_paths):
            return "high"
    if docs_or_tests_only is True:
        return "low"
    if docs_or_tests_only is False or changed_paths is not None:
        return "standard"
    return UNKNOWN


def _validate_terminal_state_timestamps(
    state: str,
    merged_at: str | None,
    closed_at: str | None,
    idx: int,
) -> None:
    if state == "merged" and merged_at is None:
        raise ProtocolError(f"records[{idx}] has state 'merged' without merged_at timestamp")
    if state == "closed" and closed_at is None and merged_at is None:
        raise ProtocolError(f"records[{idx}] has state 'closed' without closed_at timestamp")


def _normalize_collection_evidence(value, path):
    if value is None:
        return None
    evidence = _require_dict(value, path)
    normalized = {
        key: _optional_bool(evidence.get(key), f"{path}.{key}", default=False)
        for key in ("timeline_available", "comments_available", "abandoned")
    }
    trust_contract_version = evidence.get("trust_contract_version", 1)
    if type(trust_contract_version) is not int or trust_contract_version < 1:
        raise ProtocolError(f"{path}.trust_contract_version must be a positive integer")
    normalized["trust_contract_version"] = trust_contract_version
    for key in ("lifecycle", "checkpoints", "benchmark_attempts"):
        normalized[key] = []
        for idx, raw in enumerate(_require_list(evidence.get(key, []), f"{path}.{key}")):
            name = f"{path}.{key}[{idx}]"
            row = _require_dict(raw, name)
            at = row.get("at")
            item = dict(row, at=_fmt_utc_ts(_parse_utc_ts(at, f"{name}.at")) if at is not None else None)
            if key == "lifecycle":
                item["kind"] = _require_safe_token(row.get("kind"), f"{name}.kind")
                item["id"] = _optional_non_neg_int(row.get("id"), f"{name}.id")
                item["abandoned"] = _optional_bool(row.get("abandoned"), f"{name}.abandoned", default=False)
            if key == "benchmark_attempts":
                item["id"] = _require_int(row.get("id"), f"{name}.id", min_val=1)
                item["base_ref"] = _require_str(row.get("base_ref"), f"{name}.base_ref")
                for field in ("head", "base_sha"):
                    if not SHA_RE.fullmatch(_require_str(row.get(field), f"{name}.{field}")):
                        raise ProtocolError(f"{name}.{field} must be a 40-hex commit SHA")
            normalized[key].append(item)
    if trust_contract_version != COLLECTION_COMMENT_EVIDENCE_TRUST_VERSION:
        # Validate legacy and unknown-version rows above, but never let unprovable
        # comment-derived facts influence current reports.
        normalized["checkpoints"] = []
        normalized["benchmark_attempts"] = []
    if evidence.get("start") is not None:
        start = _require_dict(evidence["start"], f"{path}.start")
        for key in ("at", "window_start"):
            if start.get(key) is not None:
                _parse_utc_ts(start[key], f"{path}.start.{key}")
        normalized["start"] = {key: _require_safe_token(start.get(key), f"{path}.start.{key}")
                               for key in ("protocol_digest", "eligibility")}
        normalized["start"]["window_start"] = start.get("window_start")
    return normalized


def _extract_delivery_baseline_ready_at(
    pr_sec: dict[str, Any],
    obs: dict[str, Any],
    timing: dict[str, Any],
    idx: int,
) -> tuple[str | None, bool, str | None]:
    """Extract authoritative first-ready timestamp from delivery_baseline v1 evidence.

    Returns (ready_at_utc, ambiguous_draft_start, ready_upper_bound_utc).
    Never infers first-ready from accounting gaps or review triggers alone; if draft
    transitions are evidenced without an explicit ready_for_review_at timestamp, marks
    the start ambiguous while preserving the earliest validated ready_for_review
    trigger timestamp as an upper bound on first-ready time.
    """
    for src, key in ((pr_sec, "ready_for_review_at"), (obs, "ready_for_review_at")):
        val = src.get(key)
        if val is not None:
            ts = _fmt_utc_ts(_parse_utc_ts(val, f"records[{idx}].{key}"))
            return ts, False, ts
    if pr_sec.get("review_start_kind") == "unknown":
        return None, True, None
    if pr_sec.get("review_start_kind") == "opened_ready":
        return None, False, None

    saw_ready_trigger = False
    ready_trigger_dts: list[datetime] = []
    saw_draft_interval = False

    pro = timing.get("per_review_overhead")
    if pro is not None:
        if not isinstance(pro, dict):
            raise ProtocolError(f"records[{idx}].timing.per_review_overhead must be a JSON object")
        rows = pro.get("reviews") if "reviews" in pro else pro.get("per_review")
        if rows is not None:
            if not isinstance(rows, list):
                raise ProtocolError(f"records[{idx}].timing.per_review_overhead reviews must be a JSON array")
            for r_idx, row in enumerate(rows):
                if not isinstance(row, dict):
                    raise ProtocolError(f"records[{idx}].timing.per_review_overhead[{r_idx}] must be a JSON object")
                trig_src = row.get("trigger_source")
                if trig_src is not None and not isinstance(trig_src, str):
                    raise ProtocolError(f"records[{idx}].timing.per_review_overhead[{r_idx}].trigger_source must be a string")
                if trig_src == "ready_for_review":
                    saw_ready_trigger = True
                    trig_at = row.get("trigger_at")
                    if trig_at is not None:
                        ready_trigger_dts.append(
                            _parse_utc_ts(trig_at, f"records[{idx}].timing.per_review_overhead[{r_idx}].trigger_at")
                        )

    ua = timing.get("unknown_accounting")
    if ua is not None:
        if not isinstance(ua, dict):
            raise ProtocolError(f"records[{idx}].timing.unknown_accounting must be a JSON object")
        intervals = ua.get("unknown_intervals")
        if intervals is not None:
            if not isinstance(intervals, list):
                raise ProtocolError(f"records[{idx}].timing.unknown_accounting.unknown_intervals must be a JSON array")
            for iv_idx, iv in enumerate(intervals):
                if not isinstance(iv, dict):
                    raise ProtocolError(f"records[{idx}].timing.unknown_accounting.unknown_intervals[{iv_idx}] must be a JSON object")
                reason = iv.get("reason")
                if reason is not None and not isinstance(reason, str):
                    raise ProtocolError(f"records[{idx}].timing.unknown_accounting.unknown_intervals[{iv_idx}].reason must be a string")
                if isinstance(reason, str) and reason in DRAFT_UNKNOWN_REASONS:
                    saw_draft_interval = True

    upper_bound = _fmt_utc_ts(min(ready_trigger_dts)) if ready_trigger_dts else None
    if saw_ready_trigger or (saw_draft_interval and pr_sec.get("draft") is not True):
        return None, True, upper_bound

    return None, False, None


def _normalize_reviewer_observations(raw: Any, path: str) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ProtocolError(f"{path} must be a JSON array")
    allowed_keys = frozenset(
        {
            "reviewer",
            "model_cohort",
            "head_sha",
            "scope_verified",
            "substantive_exchanges",
            "first_pass_clean",
            "first_clean_achieved",
            "first_clean_at",
            "final_coverage_invalidated",
        }
    )
    out: list[dict[str, Any]] = []
    seen_reviewers: set[str] = set()
    for idx, entry in enumerate(raw):
        ep = f"{path}[{idx}]"
        item = _require_dict(entry, ep)
        _reject_unknown_keys(item, allowed_keys, ep)
        reviewer = _require_reviewer_token(item.get("reviewer"), f"{ep}.reviewer")
        rev_key = reviewer.lower()
        if rev_key in seen_reviewers:
            raise ProtocolError(f"{path} contains duplicate reviewer entries")
        seen_reviewers.add(rev_key)
        head_sha = item.get("head_sha")
        if head_sha is not None and (not isinstance(head_sha, str) or not SHA_RE.fullmatch(head_sha)):
            raise ProtocolError(f"{ep}.head_sha must be a 40-hex SHA or null")
        model_cohort = _require_safe_token(item.get("model_cohort") or UNKNOWN, f"{ep}.model_cohort")
        scope_verified = _optional_bool(item.get("scope_verified"), f"{ep}.scope_verified", default=False)
        exchanges = _optional_non_neg_int(item.get("substantive_exchanges"), f"{ep}.substantive_exchanges")
        first_clean = item.get("first_clean_achieved")
        if first_clean is not None and not isinstance(first_clean, bool):
            raise ProtocolError(f"{ep}.first_clean_achieved must be a boolean or null")
        first_clean_at_raw = item.get("first_clean_at")
        first_clean_at = _fmt_utc_ts(_parse_utc_ts(first_clean_at_raw, f"{ep}.first_clean_at")) if first_clean_at_raw is not None else None
        final_inv = _optional_bool(item.get("final_coverage_invalidated"), f"{ep}.final_coverage_invalidated", default=False)
        out.append(
            {
                "reviewer": reviewer,
                "model_cohort": model_cohort,
                "head_sha": head_sha,
                "scope_verified": scope_verified,
                "substantive_exchanges": exchanges,
                "first_pass_clean": _first_pass_clean(item, exchanges, first_clean, ep),
                "first_clean_achieved": first_clean,
                "first_clean_at": first_clean_at,
                "final_coverage_invalidated": final_inv,
            }
        )
    out.sort(key=lambda r: r["reviewer"].lower())
    return out


def _derive_same_revision_pair(
    head_sha: str | None,
    compromised_pair: bool,
    reviewer_observations: list[dict[str, Any]],
) -> bool:
    """Derive exact-revision pair status from two distinct reviewer observations
    with affirmative scope verification matching the nominated PR head_sha."""
    if compromised_pair or head_sha is None or not reviewer_observations:
        return False
    matched_reviewers = {
        obs["reviewer"].lower()
        for obs in reviewer_observations
        if obs["scope_verified"] is True and obs["head_sha"] == head_sha
    }
    return len(matched_reviewers) >= 2


def _first_pass_clean(raw, exchanges, eventual_clean, path):
    # Older explicit report inputs predate this field; preserve their contract.
    value = raw.get("first_pass_clean", eventual_clean is True and exchanges == 0)
    if value is not None and type(value) is not bool:
        raise ProtocolError(f"{path}.first_pass_clean must be a boolean or null")
    if value is True and (eventual_clean is not True or exchanges != 0):
        raise ProtocolError(f"{path}.first_pass_clean contradicts the exchange outcome")
    return value


def _keep_exchange_projection(raw, pr, merge, path, expected_reviewers):
    facts = raw.get("collection_evidence")
    if not isinstance(facts, dict):
        return {}
    expectation_key = EXCHANGE.expectation_key(raw)
    if "review_exchange" not in facts and expectation_key not in expected_reviewers:
        return {}
    identity = f"delivery:v1:{raw['repository']['repo'].lower()}#{pr['number']}"
    if raw.get("record_id") != identity or BASE.record_digest(raw) != raw.get("record_digest"):
        raise ProtocolError(f"{path} has an invalid delivery record identity or digest")
    return {"exchange_record": {
        "pr": {key: pr.get(key) for key in ("base_ref", "base_sha")},
        "collected_at": raw.get("collected_at"),
        "merge": {key: merge.get(key) for key in ("merge_base_sha", "merge_base_verified")},
        "collection_evidence": {
            "review_exchange": facts.get("review_exchange"),
        },
        "expectation_key": expectation_key,
    }}


def _normalize_reviewer_expectations(raw):
    """The operator may join already verified, private exact-start policy evidence."""
    if raw is None:
        return {}
    result = {}
    for value in _require_list(raw, "reviewer_expectations"):
        candidate = _require_dict(value, "reviewer_expectation")
        _reject_unknown_keys(candidate, frozenset({"record_id", "window_start", "protocol_digest", "at",
                                                     "reviewers", "evidence_ref"}), "reviewer_expectation")
        identity = _require_str(candidate.get("record_id"), "reviewer_expectation.record_id", max_len=130)
        if not re.fullmatch(r"delivery:v1:[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+#[1-9][0-9]*", identity):
            raise ProtocolError("reviewer_expectation.record_id has invalid delivery identity")
        protocol_digest = _require_str(candidate.get("protocol_digest"), "reviewer_expectation.protocol_digest")
        if not re.fullmatch(r"[0-9a-f]{12}", protocol_digest):
            raise ProtocolError("reviewer_expectation.protocol_digest must be a canonical digest")
        start = _fmt_utc_ts(_parse_utc_ts(candidate.get("window_start"), "reviewer_expectation.window_start"))
        at = _fmt_utc_ts(_parse_utc_ts(candidate.get("at"), "reviewer_expectation.at"))
        key = (identity.lower(), start, protocol_digest, at)
        if key in result:
            raise ProtocolError("reviewer_expectations contains duplicate start evidence")
        _require_str(candidate.get("evidence_ref"), "reviewer_expectation.evidence_ref", max_len=160)
        reviewers = [_require_reviewer_token(name, "reviewer_expectation.reviewers").lower()
                     for name in _require_list(candidate.get("reviewers"), "reviewer_expectation.reviewers", min_len=1)]
        if len(reviewers) != len(set(reviewers)) or UNKNOWN in reviewers:
            raise ProtocolError("reviewer_expectation.reviewers contains unknown or duplicate reviewers")
        result[key] = reviewers
    return result


def _validate_scope_and_risk(
    raw_scope: Any,
    raw_risk: Any,
    labels: list[str],
    total_lines: int | None,
    changed_paths: list[str] | None,
    docs_or_tests_only: bool | None,
    matching_cfg: dict[str, Any],
    idx: int,
) -> tuple[str, str]:
    if raw_scope is not None:
        scope_bucket = _require_str(raw_scope, f"records[{idx}].scope_bucket", max_len=32)
        if scope_bucket not in ALLOWED_SCOPE_BUCKETS:
            raise ProtocolError(f"records[{idx}].scope_bucket must be one of small, medium, large, unknown")
    else:
        scope_bucket = _infer_scope_bucket(labels, total_lines, matching_cfg)

    if raw_risk is not None:
        risk_tier = _require_str(raw_risk, f"records[{idx}].risk_tier", max_len=32)
        if risk_tier not in ALLOWED_RISK_TIERS:
            raise ProtocolError(f"records[{idx}].risk_tier must be one of low, standard, high, unknown")
    else:
        risk_tier = _infer_risk_tier(labels, changed_paths, docs_or_tests_only, matching_cfg)

    return scope_bucket, risk_tier


def _attributed_review_times(entries):
    times = []
    for row in entries if isinstance(entries, list) else []:
        if not isinstance(row, dict) or not row.get("submitted"):
            continue
        if row.get("source") == "comment":
            attributed = row.get("provenance_status") == "present" and bool(row.get("succeeded_model"))
        else:
            actor = row.get("actor")
            attributed = row.get("source") == "review" and isinstance(actor, str) and actor.endswith("[bot]")
        if attributed:
            times.append(_parse_utc_ts(row["submitted"], "review submission timestamp"))
    return times


def _normalize_record(raw: dict[str, Any], protocol: dict[str, Any], idx: int, *, expected_reviewers=None) -> dict[str, Any]:
    """Normalize either a delivery_baseline v1 record or a lightweight observation record."""
    enrolled_by_lower = {
        slug.lower(): cfg for slug, cfg in protocol["enrolled_repositories"]["repositories"].items()
    }

    if raw.get("record_kind") == "delivery_baseline":
        repo_sec = _require_dict(raw.get("repository"), f"records[{idx}].repository")
        pr_sec = _require_dict(raw.get("pr"), f"records[{idx}].pr")
        merge_sec = _require_dict(raw.get("merge"), f"records[{idx}].merge") if raw.get("merge") is not None else {}
        rev_ev = _require_dict(raw.get("review_evidence"), f"records[{idx}].review_evidence") if raw.get("review_evidence") is not None else {}
        timing = _require_dict(raw.get("timing"), f"records[{idx}].timing") if raw.get("timing") is not None else {}
        timing_win = _require_dict(timing.get("window"), f"records[{idx}].timing.window") if timing.get("window") is not None else {}
        obs = _require_dict(raw.get("observation"), f"records[{idx}].observation") if raw.get("observation") is not None else {}

        repo = _require_repo_slug(repo_sec.get("repo"), f"records[{idx}].repository.repo")
        pr_number = _require_int(pr_sec.get("number"), f"records[{idx}].pr.number", min_val=1)

        default_branch_raw = repo_sec.get("default_branch")
        base_ref_raw = pr_sec.get("base_ref")
        default_branch = default_branch_raw if isinstance(default_branch_raw, str) and default_branch_raw != UNKNOWN else None
        base_ref = base_ref_raw if isinstance(base_ref_raw, str) and base_ref_raw != UNKNOWN else None
        base_branch_unknown = default_branch is None or base_ref is None
        is_default_base = (base_ref == default_branch) if not base_branch_unknown else True

        raw_draft = pr_sec.get("draft")
        if isinstance(raw_draft, bool):
            draft = raw_draft
            draft_unknown = False
        elif raw_draft in (None, UNKNOWN):
            draft = False
            draft_unknown = True
        else:
            raise ProtocolError(f"records[{idx}].pr.draft must be a boolean or 'unknown'")

        created_at_raw = pr_sec.get("created_at")
        created_at = _fmt_utc_ts(_parse_utc_ts(created_at_raw, f"records[{idx}].pr.created_at")) if created_at_raw is not None else None
        ready_at, start_ambiguous, ready_upper_bound = _extract_delivery_baseline_ready_at(pr_sec, obs, timing, idx)
        opened_ready = pr_sec.get("review_start_kind") == "opened_ready"
        draft_never_ready = draft and not opened_ready and ready_at is None and not start_ambiguous
        non_draft_at = ready_at or (created_at if not start_ambiguous and (opened_ready or not draft) else None)
        start_rule = protocol["window"]["eligible_start_timestamp_rule"]
        if start_rule == "ready_for_review_or_created_at_utc":
            eligible_start_at = non_draft_at
        else:
            eligible_start_at = created_at

        labels = _require_str_list(pr_sec.get("labels"), f"records[{idx}].pr.labels", max_len=80)
        additions = _optional_non_neg_int(pr_sec.get("additions"), f"records[{idx}].pr.additions")
        deletions = _optional_non_neg_int(pr_sec.get("deletions"), f"records[{idx}].pr.deletions")
        changed_files = _optional_non_neg_int(pr_sec.get("changed_files"), f"records[{idx}].pr.changed_files")
        total_lines = (additions + deletions) if (additions is not None and deletions is not None) else None

        state_raw = pr_sec.get("state")
        state = _require_str(state_raw, f"records[{idx}].pr.state", max_len=32).lower() if state_raw is not None else UNKNOWN
        merged_at_raw = merge_sec.get("merged_at") or pr_sec.get("merged_at")
        closed_at_raw = pr_sec.get("closed_at")
        if merged_at_raw is not None:
            state = "merged"
        merged_at = _fmt_utc_ts(_parse_utc_ts(merged_at_raw, f"records[{idx}].merge.merged_at")) if merged_at_raw is not None else None
        closed_at = _fmt_utc_ts(_parse_utc_ts(closed_at_raw, f"records[{idx}].pr.closed_at")) if closed_at_raw is not None else None
        _validate_terminal_state_timestamps(state, merged_at, closed_at, idx)

        missing_data = raw.get("missing_data")
        if missing_data is not None and not isinstance(missing_data, list):
            raise ProtocolError(f"records[{idx}].missing_data must be a JSON array")
        missing_data_list = missing_data or []

        incomplete_flag = _optional_bool(raw.get("incomplete"), f"records[{idx}].incomplete", default=False) or bool(missing_data_list)
        timing_censored = timing_win.get("censored") is True
        open_only_incomplete = state == "open" and timing_censored and not missing_data_list

        reviewer_observations = _normalize_reviewer_observations(
            obs.get("reviewer_observations"), f"records[{idx}].observation.reviewer_observations"
        )
        entries = rev_ev.get("entries")
        reviews_present = (isinstance(entries, list) and len(entries) > 0) or len(reviewer_observations) > 0
        reviewer_attributed = reviews_present and not any(
            isinstance(m, dict) and m.get("section") == "review_evidence" for m in missing_data_list
        )

        changed_paths = _require_str_list(obs.get("changed_paths"), f"records[{idx}].observation.changed_paths") if obs.get("changed_paths") is not None else None
        docs_or_tests = obs.get("docs_or_tests_only")
        if docs_or_tests is not None and not isinstance(docs_or_tests, bool):
            raise ProtocolError(f"records[{idx}].observation.docs_or_tests_only must be a boolean")
        scope_bucket, risk_tier = _validate_scope_and_risk(
            obs.get("scope_bucket"), obs.get("risk_tier"), labels, total_lines, changed_paths, docs_or_tests, protocol["matching"], idx
        )

        author_raw = pr_sec.get("author_type")
        author_type = _require_str(author_raw, f"records[{idx}].pr.author_type", max_len=40).lower() if author_raw is not None else UNKNOWN
        if author_type == "user":
            author_type = "human"

        default_cat = enrolled_by_lower.get(repo.lower(), {}).get("category", UNKNOWN)
        policy_cohort = _require_safe_token(obs.get("policy_cohort") or default_cat, f"records[{idx}].observation.policy_cohort")
        model_cohort = _require_safe_token(obs.get("model_cohort") or UNKNOWN, f"records[{idx}].observation.model_cohort")

        substantive_exchanges = _optional_non_neg_int(
            obs.get("substantive_exchanges"), f"records[{idx}].observation.substantive_exchanges"
        )
        first_clean = obs.get("first_clean_achieved")
        if first_clean is not None and not isinstance(first_clean, bool):
            raise ProtocolError(f"records[{idx}].observation.first_clean_achieved must be a boolean or null")
        first_clean_at_raw = obs.get("first_clean_at")
        first_clean_at = (
            _fmt_utc_ts(_parse_utc_ts(first_clean_at_raw, f"records[{idx}].observation.first_clean_at"))
            if first_clean_at_raw is not None
            else None
        )
        unresolved_round = _optional_pos_int(obs.get("unresolved_round"), f"records[{idx}].observation.unresolved_round")

        head_sha_raw = pr_sec.get("head_sha")
        head_sha = head_sha_raw if isinstance(head_sha_raw, str) and SHA_RE.fullmatch(head_sha_raw) else None
        compromised_pair = _optional_bool(obs.get("compromised_pair"), f"records[{idx}].observation.compromised_pair", default=False)
        _optional_bool(obs.get("same_revision_pair"), f"records[{idx}].observation.same_revision_pair", default=False)
        same_rev_pair = _derive_same_revision_pair(head_sha, compromised_pair, reviewer_observations)

        # PR-level primary exchange evidence is required for completed records (enrichment cannot override missing coverage)
        has_primary_evidence = substantive_exchanges is not None and first_clean is not None
        source_complete = (
            (not incomplete_flag or open_only_incomplete)
            and not base_branch_unknown
            and not draft_unknown
            and not start_ambiguous
        )
        obs_complete = _optional_bool(obs.get("complete"), f"records[{idx}].observation.complete", default=True)
        obs_attributed = _optional_bool(obs.get("reviewer_attributed"), f"records[{idx}].observation.reviewer_attributed", default=True)

        return {
            "repo": repo,
            "pr_number": pr_number,
            "state": state,
            "draft": draft,
            "draft_never_ready": draft_never_ready,
            "start_ambiguous": start_ambiguous,
            "ready_upper_bound_at": ready_upper_bound,
            "collection_evidence": _normalize_collection_evidence(raw.get("collection_evidence"),
                                                                    f"records[{idx}].collection_evidence"),
            "collected_at": raw.get("collected_at"),
            "non_draft_at": non_draft_at,
            "created_at": created_at,
            "eligible_start_at": eligible_start_at,
            "merged_at": merged_at,
            "closed_at": closed_at,
            "head_sha": head_sha,
            "is_default_base": is_default_base,
            "base_branch_unknown": base_branch_unknown,
            "author_type": author_type,
            "labels": labels,
            "changed_files": changed_files,
            "total_lines": total_lines,
            "pilot_or_synthetic": _optional_bool(obs.get("pilot_or_synthetic"), f"records[{idx}].observation.pilot_or_synthetic", default=False),
            "scope_bucket": scope_bucket,
            "risk_tier": risk_tier,
            "policy_cohort": policy_cohort,
            "model_cohort": model_cohort,
            "paired_eligible": _optional_bool(obs.get("paired_eligible"), f"records[{idx}].observation.paired_eligible", default=len(reviewer_observations) >= 2),
            "same_revision_pair": same_rev_pair,
            "compromised_pair": compromised_pair,
            "complete": source_complete and obs_complete and (state == "open" or has_primary_evidence),
            "source_record_complete": source_complete and obs_complete,
            "reviewer_attributed": reviewer_attributed and obs_attributed,
            "attributed_review_times": _attributed_review_times(entries) if obs_attributed and raw.get("collection_evidence") is not None else [],
            "substantive_exchanges": substantive_exchanges,
            "first_pass_clean": _first_pass_clean(obs, substantive_exchanges, first_clean, f"records[{idx}].observation"),
            "first_clean_achieved": first_clean,
            "first_clean_at": first_clean_at,
            "final_coverage_invalidated": _optional_bool(obs.get("final_coverage_invalidated"), f"records[{idx}].observation.final_coverage_invalidated", default=False),
            "convergence_cap_reached": _optional_bool(obs.get("convergence_cap_reached"), f"records[{idx}].observation.convergence_cap_reached", default=False),
            "unresolved_round": unresolved_round,
            "reviewer_observations": reviewer_observations,
            "non_substantive_events": _normalize_non_substantive(obs.get("non_substantive_events")),
            "follow_up_escapes": _normalize_follow_up_escapes(obs.get("follow_up_escapes")),
            **(_keep_exchange_projection(raw, pr_sec, merge_sec, f"records[{idx}]", expected_reviewers)
               if expected_reviewers is not None else {}),
        }

    # Lightweight sanitized observation record
    repo = _require_repo_slug(raw.get("repo"), f"records[{idx}].repo")
    pr_number = _require_int(raw.get("pr_number"), f"records[{idx}].pr_number", min_val=1)
    draft = _optional_bool(raw.get("draft"), f"records[{idx}].draft", default=False)
    created_at_raw = raw.get("created_at")
    ready_at_raw = raw.get("ready_for_review_at")
    eligible_start_raw = raw.get("eligible_start_at")
    if eligible_start_raw is None:
        if protocol["window"]["eligible_start_timestamp_rule"] == "ready_for_review_or_created_at_utc":
            eligible_start_raw = ready_at_raw if ready_at_raw is not None else (None if draft else created_at_raw)
        else:
            eligible_start_raw = created_at_raw

    state_raw = raw.get("state")
    state = _require_str(state_raw, f"records[{idx}].state", max_len=32).lower() if state_raw is not None else UNKNOWN
    merged_at_raw = raw.get("merged_at")
    closed_at_raw = raw.get("closed_at")
    if merged_at_raw is not None:
        state = "merged"
    merged_at = _fmt_utc_ts(_parse_utc_ts(merged_at_raw, f"records[{idx}].merged_at")) if merged_at_raw is not None else None
    closed_at = _fmt_utc_ts(_parse_utc_ts(closed_at_raw, f"records[{idx}].closed_at")) if closed_at_raw is not None else None
    _validate_terminal_state_timestamps(state, merged_at, closed_at, idx)

    labels = _require_str_list(raw.get("labels"), f"records[{idx}].labels", max_len=80)
    changed_files = _optional_non_neg_int(raw.get("changed_files"), f"records[{idx}].changed_files")
    total_lines = _optional_non_neg_int(raw.get("total_lines"), f"records[{idx}].total_lines")

    changed_paths = _require_str_list(raw.get("changed_paths"), f"records[{idx}].changed_paths") if raw.get("changed_paths") is not None else None
    docs_or_tests = raw.get("docs_or_tests_only")
    if docs_or_tests is not None and not isinstance(docs_or_tests, bool):
        raise ProtocolError(f"records[{idx}].docs_or_tests_only must be a boolean")
    scope_bucket, risk_tier = _validate_scope_and_risk(
        raw.get("scope_bucket"), raw.get("risk_tier"), labels, total_lines, changed_paths, docs_or_tests, protocol["matching"], idx
    )

    exchanges = _optional_non_neg_int(raw.get("substantive_exchanges"), f"records[{idx}].substantive_exchanges")
    first_clean = raw.get("first_clean_achieved")
    if first_clean is not None and not isinstance(first_clean, bool):
        raise ProtocolError(f"records[{idx}].first_clean_achieved must be a boolean or null")
    first_clean_at_raw = raw.get("first_clean_at")
    first_clean_at = (
        _fmt_utc_ts(_parse_utc_ts(first_clean_at_raw, f"records[{idx}].first_clean_at"))
        if first_clean_at_raw is not None
        else None
    )
    unresolved_round = _optional_pos_int(raw.get("unresolved_round"), f"records[{idx}].unresolved_round")

    head_sha = raw.get("head_sha")
    if head_sha is not None and (not isinstance(head_sha, str) or not SHA_RE.fullmatch(head_sha)):
        raise ProtocolError(f"records[{idx}].head_sha must be a 40-hex SHA or null")

    reviewer_observations = _normalize_reviewer_observations(
        raw.get("reviewer_observations"), f"records[{idx}].reviewer_observations"
    )
    compromised_pair = _optional_bool(raw.get("compromised_pair"), f"records[{idx}].compromised_pair", default=False)
    _optional_bool(raw.get("same_revision_pair"), f"records[{idx}].same_revision_pair", default=False)
    same_rev_pair = _derive_same_revision_pair(head_sha, compromised_pair, reviewer_observations)

    default_cat = enrolled_by_lower.get(repo.lower(), {}).get("category", UNKNOWN)
    policy_cohort = _require_safe_token(raw.get("policy_cohort") or default_cat, f"records[{idx}].policy_cohort")
    model_cohort = _require_safe_token(raw.get("model_cohort") or UNKNOWN, f"records[{idx}].model_cohort")

    author_raw = raw.get("author_type")
    author_type = _require_str(author_raw, f"records[{idx}].author_type", max_len=40).lower() if author_raw is not None else "human"

    has_primary_evidence = exchanges is not None and first_clean is not None
    raw_complete = _optional_bool(raw.get("complete"), f"records[{idx}].complete", default=False)
    effective_complete = raw_complete and (state == "open" or has_primary_evidence)
    non_draft_raw = ready_at_raw or raw.get("eligible_start_at") or (created_at_raw if not draft else None)

    return {
        "repo": repo,
        "pr_number": pr_number,
        "state": state,
        "draft": draft,
        "draft_never_ready": _optional_bool(
            raw.get("draft_never_ready"),
            f"records[{idx}].draft_never_ready",
            default=(draft and ready_at_raw is None and raw.get("eligible_start_at") is None),
        ),
        "start_ambiguous": False,
        "ready_upper_bound_at": None,
        "created_at": _fmt_utc_ts(_parse_utc_ts(created_at_raw, f"records[{idx}].created_at")) if created_at_raw is not None else None,
        "eligible_start_at": _fmt_utc_ts(_parse_utc_ts(eligible_start_raw, f"records[{idx}].eligible_start_at")) if eligible_start_raw is not None else None,
        "non_draft_at": _fmt_utc_ts(_parse_utc_ts(non_draft_raw, f"records[{idx}].ready_for_review_at")) if non_draft_raw is not None else None,
        "merged_at": merged_at,
        "closed_at": closed_at,
        "head_sha": head_sha,
        "is_default_base": _optional_bool(raw.get("is_default_base"), f"records[{idx}].is_default_base", default=True),
        "author_type": author_type,
        "labels": labels,
        "changed_files": changed_files,
        "total_lines": total_lines,
        "pilot_or_synthetic": _optional_bool(raw.get("pilot_or_synthetic"), f"records[{idx}].pilot_or_synthetic", default=False),
        "scope_bucket": scope_bucket,
        "risk_tier": risk_tier,
        "policy_cohort": policy_cohort,
        "model_cohort": model_cohort,
        "paired_eligible": _optional_bool(raw.get("paired_eligible"), f"records[{idx}].paired_eligible", default=len(reviewer_observations) >= 2),
        "same_revision_pair": same_rev_pair,
        "compromised_pair": compromised_pair,
        "complete": effective_complete,
        "reviewer_attributed": _optional_bool(raw.get("reviewer_attributed"), f"records[{idx}].reviewer_attributed", default=False),
        "substantive_exchanges": exchanges,
        "first_pass_clean": _first_pass_clean(raw, exchanges, first_clean, f"records[{idx}]"),
        "first_clean_achieved": first_clean,
        "first_clean_at": first_clean_at,
        "final_coverage_invalidated": _optional_bool(raw.get("final_coverage_invalidated"), f"records[{idx}].final_coverage_invalidated", default=False),
        "convergence_cap_reached": _optional_bool(raw.get("convergence_cap_reached"), f"records[{idx}].convergence_cap_reached", default=False),
        "unresolved_round": unresolved_round,
        "reviewer_observations": reviewer_observations,
        "non_substantive_events": _normalize_non_substantive(raw.get("non_substantive_events")),
        "follow_up_escapes": _normalize_follow_up_escapes(raw.get("follow_up_escapes")),
    }


def _normalize_non_substantive(raw: Any) -> dict[str, int]:
    out = {cls: 0 for cls in NON_SUBSTANTIVE_EVENT_CLASSES}
    if raw is None:
        return out
    if not isinstance(raw, dict):
        raise ProtocolError("non_substantive_events must be a JSON object")
    for cls in NON_SUBSTANTIVE_EVENT_CLASSES:
        val = raw.get(cls, 0)
        if not _is_int(val) or val < 0:
            raise ProtocolError(f"non_substantive_events.{cls} must be a non-negative integer")
        out[cls] = val
    return out


def _normalize_follow_up_escapes(raw: Any) -> dict[str, int | None]:
    out: dict[str, int | None] = {"7d": None, "30d": None, "90d": None}
    if raw is None:
        return out
    if not isinstance(raw, dict):
        raise ProtocolError("follow_up_escapes must be a JSON object")
    for key in ("7d", "30d", "90d"):
        val = raw.get(key)
        if val is not None:
            if not _is_int(val) or val < 0:
                raise ProtocolError(f"follow_up_escapes.{key} must be a non-negative integer or null")
            out[key] = val
    return out


def _normalize_regression_linkage_inputs(
    raw: Any,
    *,
    eval_dt: datetime,
) -> dict[tuple[str, int], dict[str, Any]]:
    """Parse regression-linkage.py v1 records or observation-escapes envelope with strict cutoff checks."""
    if raw is None:
        return {}
    entries: list[dict[str, Any]] = []
    if isinstance(raw, dict) and raw.get("record_kind") == "observation_follow_up_escapes":
        if raw.get("schema_version") != 1 or not isinstance(raw.get("by_pr"), dict):
            raise ProtocolError("Invalid observation_follow_up_escapes envelope")
        if raw.get("evaluated_at") is not None:
            env_eval = _parse_utc_ts(raw.get("evaluated_at"), "observation_follow_up_escapes.evaluated_at")
            if env_eval != eval_dt:
                raise ProtocolError("observation_follow_up_escapes.evaluated_at must match report evaluated_at_utc")
        for item in raw["by_pr"].values():
            if not isinstance(item, dict):
                raise ProtocolError("observation_follow_up_escapes.by_pr values must be objects")
            entries.append(item)
    elif isinstance(raw, dict):
        entries = [raw]
    elif isinstance(raw, list):
        for idx, item in enumerate(raw):
            if not isinstance(item, dict):
                raise ProtocolError(f"regression_records[{idx}] must be a JSON object")
            entries.append(item)
    else:
        raise ProtocolError("regression_records must be a JSON object or array")

    by_pr: dict[tuple[str, int], dict[str, Any]] = {}
    for idx, entry in enumerate(entries):
        if entry.get("record_kind") == "regression_linkage":
            if entry.get("schema_version") != 1:
                raise ProtocolError(f"regression_records[{idx}] requires schema_version 1")
            repo = _require_repo_slug((entry.get("repository") or {}).get("repo"), f"regression_records[{idx}].repository.repo")
            pr_obj = entry.get("pr")
            if not isinstance(pr_obj, dict):
                raise ProtocolError(f"regression_records[{idx}].pr must be a JSON object")
            pr_num = _require_int(pr_obj.get("number"), f"regression_records[{idx}].pr.number", min_val=1)
            pr_merged = pr_obj.get("merged")
            if not isinstance(pr_merged, bool):
                raise ProtocolError(f"regression_records[{idx}].pr.merged must be boolean")
            pr_merged_dt = _parse_utc_ts(pr_obj.get("merged_at"), f"regression_records[{idx}].pr.merged_at") if pr_obj.get("merged_at") is not None else None
            rec_eval = _parse_utc_ts(entry.get("evaluated_at"), f"regression_records[{idx}].evaluated_at")
            escapes = _normalize_follow_up_escapes(entry.get("follow_up_escapes"))
            if any(v is not None for v in escapes.values()):
                if not pr_merged or pr_merged_dt is None:
                    raise ProtocolError(f"regression_records[{idx}] cannot supply non-null follow_up_escapes for unmerged PR")
            wins = entry.get("windows")
            if not isinstance(wins, dict):
                raise ProtocolError(f"regression_records[{idx}].windows must be a JSON object")
            probable_total = len((entry.get("links") or {}).get("probable") or [])
            uncertain_total = len((entry.get("links") or {}).get("uncertain") or [])
            raw_inc = entry.get("incomplete_windows")
            if raw_inc is not None and not isinstance(raw_inc, list):
                raise ProtocolError(f"regression_records[{idx}].incomplete_windows must be a list")
            raw_imm = entry.get("immature_windows")
            if raw_imm is not None and not isinstance(raw_imm, list):
                raise ProtocolError(f"regression_records[{idx}].immature_windows must be a list")
            incomplete_wins = list(raw_inc or [])
            immature_wins = list(raw_imm or [])
            # Require a matching mature_complete window agreeing with confirmed_count and zero incomplete/immature markers!
            for d in REQUIRED_FOLLOW_UP_WINDOWS:
                wkey = f"d{d}"
                hkey = f"{d}d"
                w = wins.get(wkey)
                if isinstance(w, dict) and w.get("status") == "incomplete" and wkey not in incomplete_wins:
                    incomplete_wins.append(wkey)
                esc_val = escapes.get(hkey)
                if esc_val is not None:
                    if not isinstance(w, dict):
                        raise ProtocolError(f"regression_records[{idx}] missing window metadata for non-null escape count {hkey}")
                    if w.get("status") != "mature_complete":
                        raise ProtocolError(f"regression_records[{idx}] cannot supply non-null escape count for {w.get('status')} window {wkey}")
                    if wkey in incomplete_wins or wkey in immature_wins:
                        raise ProtocolError(f"regression_records[{idx}] cannot supply non-null escape count for incomplete/immature window {wkey}")
                    conf_cnt = w.get("confirmed_count")
                    if not _is_int(conf_cnt) or conf_cnt != esc_val:
                        raise ProtocolError(f"regression_records[{idx}] follow_up_escapes.{hkey} disagrees with windows.{wkey}.confirmed_count")
        else:
            repo = _require_repo_slug(entry.get("repo"), f"regression_records[{idx}].repo")
            pr_num = _require_int(entry.get("pr_number"), f"regression_records[{idx}].pr_number", min_val=1)
            rec_eval = _parse_utc_ts(entry.get("evaluated_at"), f"regression_records[{idx}].evaluated_at")
            escapes = _normalize_follow_up_escapes(entry.get("follow_up_escapes"))
            p_counts = entry.get("probable_counts")
            if p_counts is not None and not isinstance(p_counts, dict):
                raise ProtocolError(f"regression_records[{idx}].probable_counts must be an object")
            u_counts = entry.get("uncertain_counts")
            if u_counts is not None and not isinstance(u_counts, dict):
                raise ProtocolError(f"regression_records[{idx}].uncertain_counts must be an object")
            raw_pt = entry.get("probable_total")
            raw_ut = entry.get("uncertain_total")
            if raw_pt is not None:
                probable_total = _require_int(raw_pt, f"regression_records[{idx}].probable_total", min_val=0)
            else:
                probable_total = max((int(v) for v in (p_counts or {}).values() if _is_int(v) and v >= 0), default=0)
            if raw_ut is not None:
                uncertain_total = _require_int(raw_ut, f"regression_records[{idx}].uncertain_total", min_val=0)
            else:
                uncertain_total = max((int(v) for v in (u_counts or {}).values() if _is_int(v) and v >= 0), default=0)
            raw_inc = entry.get("incomplete_windows")
            if raw_inc is not None and not isinstance(raw_inc, list):
                raise ProtocolError(f"regression_records[{idx}].incomplete_windows must be a list")
            raw_imm = entry.get("immature_windows")
            if raw_imm is not None and not isinstance(raw_imm, list):
                raise ProtocolError(f"regression_records[{idx}].immature_windows must be a list")
            incomplete_wins = list(raw_inc or [])
            immature_wins = list(raw_imm or [])
            for d in REQUIRED_FOLLOW_UP_WINDOWS:
                wkey = f"d{d}"
                if (wkey in incomplete_wins or wkey in immature_wins) and escapes.get(f"{d}d") is not None:
                    raise ProtocolError(
                        f"regression_records[{idx}] cannot supply non-null escape count for incomplete/immature window {wkey}"
                    )

        if rec_eval != eval_dt:
            raise ProtocolError(f"regression_records[{idx}].evaluated_at must match report evaluated_at_utc")
        key = (repo.lower(), pr_num)
        normalized = {
            "follow_up_escapes": escapes,
            "probable_total": probable_total,
            "uncertain_total": uncertain_total,
            "incomplete_windows": incomplete_wins,
        }
        if key in by_pr:
            if by_pr[key] != normalized:
                raise ProtocolError(f"Conflicting duplicate regression records for {repo}#{pr_num}")
        else:
            by_pr[key] = normalized
    return by_pr


def _dedupe_records(records: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    seen: dict[tuple[str, int], dict[str, Any]] = {}
    duplicates_skipped = 0
    for rec in records:
        key = (rec["repo"].lower(), rec["pr_number"])
        if key not in seen:
            seen[key] = rec
            continue
        existing = seen[key]
        if {**existing, "repo": existing["repo"].lower()} == {**rec, "repo": rec["repo"].lower()}:
            duplicates_skipped += 1
        else:
            raise ProtocolError(f"Conflicting duplicate records for PR #{rec['pr_number']} in repository")
    ordered = [seen[k] for k in sorted(seen)]
    return ordered, duplicates_skipped


def _percentile(sorted_vals: list[int], pct: float) -> float | None:
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = (len(sorted_vals) - 1) * pct
    low = math.floor(pos)
    high = math.ceil(pos)
    if low == high:
        return float(sorted_vals[low])
    weight = pos - low
    return round(sorted_vals[low] * (1.0 - weight) + sorted_vals[high] * weight, 4)


def _rate(num: int, den: int) -> float | None:
    if den <= 0:
        return None
    return round(num / den, 4)


def _summarize_historical(records: list[dict[str, Any]], *, separated_from_input: int = 0) -> dict[str, Any]:
    by_repo = Counter(rec["repo"] for rec in records)
    return {
        "role": "feasibility_only",
        "excluded_from_prospective_metrics": True,
        "total_records": len(records),
        "separated_from_prospective_input": separated_from_input,
        "repositories": dict(sorted(by_repo.items())),
    }


def _is_demonstrably_historical(rec: dict[str, Any], start_dt: datetime) -> bool:
    """Return True if terminal timestamps or a ready-trigger upper bound prove
    the PR's first-ready transition occurred strictly before day_zero_utc."""
    for field in ("merged_at", "closed_at", "ready_upper_bound_at"):
        ts_raw = rec.get(field)
        if ts_raw is not None:
            if _parse_utc_ts(ts_raw, f"record.{field}") < start_dt:
                return True
    return False


def build_baseline(
    protocol: dict[str, Any],
    *,
    day_zero_utc: str,
    prerequisites_status: dict[str, Any] | None = None,
    historical_records: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Generate a frozen day-zero baseline manifest with exact UTC boundaries."""
    start_dt = _parse_utc_ts(day_zero_utc, "day_zero_utc")
    duration_days = protocol["window"]["duration_days"]
    end_dt = start_dt + timedelta(days=duration_days)
    protocol_digest = _canonical_digest(protocol)

    ready_to_start, verified_prereqs, unverified_prereqs = _evaluate_prerequisites(protocol, prerequisites_status)

    # Validate historical feasibility records are strictly pre-day-zero
    normalized_hist: list[dict[str, Any]] = []
    for idx, raw in enumerate(historical_records or []):
        rec = _normalize_record(raw, protocol, idx)
        if rec["start_ambiguous"]:
            if not _is_demonstrably_historical(rec, start_dt):
                raise ProtocolError(
                    f"historical[{idx}] has an ambiguous draft-to-ready start; provide an explicit ready_for_review_at timestamp"
                )
        else:
            ts_raw = rec["eligible_start_at"] or rec["created_at"]
            if ts_raw is not None:
                rec_dt = _parse_utc_ts(ts_raw, f"historical[{idx}].eligible_start_at")
                if rec_dt >= start_dt:
                    raise ProtocolError(
                        f"historical[{idx}] timestamp is on or after day_zero_utc; keep prospective records out of historical feasibility data"
                    )
        normalized_hist.append(rec)
    normalized_hist, hist_dupes = _dedupe_records(normalized_hist)

    enrolled_repos = protocol["enrolled_repositories"]["repositories"]
    primary_repos = sorted(slug for slug, cfg in enrolled_repos.items() if cfg["primary_exchange_cohort"])
    observed_only_repos = sorted(slug for slug, cfg in enrolled_repos.items() if not cfg["primary_exchange_cohort"])

    baseline: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "record_kind": BASELINE_KIND,
        "protocol_id": protocol["protocol_id"],
        "protocol_version": protocol["protocol_version"],
        "protocol_digest": protocol_digest,
        "window": {
            "start_utc": _fmt_utc_ts(start_dt),
            "end_utc": _fmt_utc_ts(end_dt),
            "duration_days": duration_days,
            "duration_seconds": int((end_dt - start_dt).total_seconds()),
            "timezone": "UTC",
            "boundary_semantics": protocol["window"]["boundary_semantics"],
            "eligible_start_timestamp_rule": protocol["window"]["eligible_start_timestamp_rule"],
            "follow_up_windows_days": list(protocol["window"]["follow_up_windows_days"]),
        },
        "enrolled_repositories": {
            "total": len(enrolled_repos),
            "primary_exchange_cohort": primary_repos,
            "observed_non_primary": observed_only_repos,
            "implicit_enrollment": False,
        },
        "pre_day_zero_readiness": {
            "ready_to_start_clock": ready_to_start,
            "verified": verified_prereqs,
            "unverified": unverified_prereqs,
        },
        "hypothesis": dict(protocol["hypothesis"]),
        "historical_feasibility": {
            **_summarize_historical(normalized_hist),
            "duplicates_skipped": hist_dupes,
        },
        "thresholds": {
            "min_eligible_starts_total": protocol["completeness_and_sample_size"]["min_eligible_starts_total"],
            "exploratory_target_range": list(protocol["completeness_and_sample_size"]["exploratory_target_range"]),
            "min_eligible_starts_per_cohort": protocol["completeness_and_sample_size"]["min_eligible_starts_per_cohort"],
            "min_record_completeness_rate": protocol["completeness_and_sample_size"]["min_record_completeness_rate"],
            "min_reviewer_attribution_rate": protocol["completeness_and_sample_size"]["min_reviewer_attribution_rate"],
            "min_same_revision_pair_rate": protocol["completeness_and_sample_size"]["min_same_revision_pair_rate"],
            "max_attrition_rate": protocol["completeness_and_sample_size"]["max_attrition_rate"],
        },
    }
    baseline["baseline_digest"] = _canonical_digest(baseline)
    return baseline


def verify_baseline_manifest(base_doc: Any, protocol: dict[str, Any]) -> dict[str, Any]:
    """Verify schema version, protocol digest, and self-consistent baseline_digest."""
    doc = _require_dict(base_doc, "baseline")
    if not _is_int(doc.get("schema_version")) or doc.get("schema_version") != SCHEMA_VERSION:
        raise ProtocolError(f"baseline.schema_version must be {SCHEMA_VERSION}")
    if doc.get("record_kind") != BASELINE_KIND:
        raise ProtocolError("baseline file must be an observation_baseline manifest")
    if doc.get("protocol_digest") != _canonical_digest(protocol):
        raise ProtocolError("baseline protocol_digest does not match the provided protocol")
    claimed_digest = doc.get("baseline_digest")
    if not isinstance(claimed_digest, str) or len(claimed_digest) != 12:
        raise ProtocolError("baseline.baseline_digest is missing or malformed")
    payload_without_digest = {k: v for k, v in doc.items() if k != "baseline_digest"}
    if _canonical_digest(payload_without_digest) != claimed_digest:
        raise ProtocolError("baseline_digest integrity check failed")
    return doc


def _within_cutoff(ts: datetime, *, end_dt: datetime, eval_dt: datetime, window_complete: bool) -> bool:
    """Enforce half-open [start_utc, end_utc) when complete, and <= eval_dt when interim."""
    if window_complete:
        return ts < end_dt
    return ts < end_dt and ts <= eval_dt


def readiness_exclusion(record, eligibility, cutoff, *, inclusive):
    if not eligibility["require_non_draft_start_in_window"] or record["start_ambiguous"]:
        return None
    if record["draft_never_ready"] or record["eligible_start_at"] is None:
        return "draft_never_ready"
    if record["non_draft_at"]:
        ready = _parse_utc_ts(record["non_draft_at"], "non_draft_at")
        if ready > cutoff or (ready == cutoff and not inclusive):
            return "post_window"
    return None


def start_exclusion(record, eligibility, excluded_labels, *, cutoff, inclusive=False):
    """Apply the same start exclusions when collecting and when reporting."""
    if record["pilot_or_synthetic"] or any(label in excluded_labels for label in record["labels"]):
        return "pilot_or_synthetic"
    if record["author_type"] == "bot" or record["author_type"] not in eligibility["allowed_author_types"]:
        return "bot_authored"
    readiness = readiness_exclusion(record, eligibility, cutoff, inclusive=inclusive)
    if readiness:
        return readiness
    if eligibility["require_default_base_branch"] and record["is_default_base"] is False:
        return "non_default_base"
    if eligibility["require_non_zero_diff"] and (record["changed_files"] == 0 or record["total_lines"] == 0):
        return "trivial_zero_diff"
    return None


def collection_outcome_at(pr, facts, observed_at, cutoff, *, inclusive=False):
    """Read a collector's terminal outcome at the cutoff, independent of the latest PR state."""
    unknown = {"state": UNKNOWN, "at": None, "detail": UNKNOWN}
    def within(at):
        return at < cutoff or (inclusive and at == cutoff)

    merged = pr.get("merged_at")
    if merged and within(_parse_utc_ts(merged, "merge timestamp")):
        return {"state": "merged", "at": merged, "detail": "merged"}
    observed = _parse_utc_ts(observed_at, "collected_at") if observed_at else None
    if observed is None or observed < cutoff or not facts.get("timeline_available"):
        return unknown
    transitions = []
    for event in facts.get("lifecycle", []):
        if event["kind"] not in {"closed", "reopened", "merged"}:
            continue
        if not event["at"]:
            return unknown
        at = _parse_utc_ts(event["at"], "lifecycle timestamp")
        transitions.append((at, event.get("id") or 0, event["kind"], event.get("abandoned")))
    if pr.get("closed_at"):
        at = _parse_utc_ts(pr["closed_at"], "close timestamp")
        if not any(item[0] == at and item[2] in {"closed", "merged"} for item in transitions):
            transitions.append((at, 0, "closed", facts.get("abandoned")))
    latest = max(transitions, default=None)
    if pr["state"] == "open" and latest and latest[2] in {"closed", "merged"} and within(latest[0]):
        # There was a reopen, but its timestamp is missing; don't infer which state applied.
        return unknown
    event = max((item for item in transitions if within(item[0])), default=None)
    if event is None or event[2] == "reopened":
        return {"state": "open", "at": None, "detail": "open"}
    at, _, kind, abandoned = event
    return {"state": kind, "at": _fmt_utc_ts(at),
            "detail": ("abandoned" if abandoned else "closed_unmerged") if kind == "closed" else kind}


def _is_clean_by_cutoff(
    first_clean: bool | None,
    first_clean_at: str | None,
    *,
    is_censored: bool,
    end_dt: datetime,
    eval_dt: datetime,
    window_complete: bool,
) -> bool:
    if first_clean is not True:
        return False
    if first_clean_at is not None:
        clean_dt = _parse_utc_ts(first_clean_at, "first_clean_at")
        return _within_cutoff(clean_dt, end_dt=end_dt, eval_dt=eval_dt, window_complete=window_complete)
    # Without an explicit pre-cutoff clean timestamp, censored/post-window outcomes cannot improve the frozen window
    return not is_censored


def build_report(
    protocol: dict[str, Any],
    *,
    day_zero_utc: str,
    evaluated_at_utc: str,
    records: list[dict[str, Any]],
    historical_records: list[dict[str, Any]] | None = None,
    regression_records: list[dict[str, Any]] | dict[str, Any] | None = None,
    reviewer_expectations: list[dict[str, Any]] | None = None,
    prerequisites_verified: bool = False,
    unexplained_mode_discrepancies: int = 0,
    coverage_declined: bool = False,
    escape_increased: bool = False,
    baseline_digest: str | None = None,
) -> dict[str, Any]:
    """Generate the 30-day observation report with strict censoring, maturity, and inconclusive checks."""
    start_dt = _parse_utc_ts(day_zero_utc, "day_zero_utc")
    eval_dt = _parse_utc_ts(evaluated_at_utc, "evaluated_at_utc")
    duration_days = protocol["window"]["duration_days"]
    end_dt = start_dt + timedelta(days=duration_days)
    protocol_digest = _canonical_digest(protocol)
    expected_reviewers = _normalize_reviewer_expectations(reviewer_expectations)

    if not _is_int(unexplained_mode_discrepancies) or unexplained_mode_discrepancies < 0:
        raise ProtocolError("unexplained_mode_discrepancies must be >= 0")

    elapsed_seconds = max(0.0, (eval_dt - start_dt).total_seconds())
    complete_days_elapsed = int(elapsed_seconds // 86400)
    window_complete = eval_dt >= end_dt

    # Normalize & dedupe prospective input records
    norm_input = [_normalize_record(raw, protocol, idx, expected_reviewers=expected_reviewers)
                  for idx, raw in enumerate(records)]
    norm_input, input_dupes = _dedupe_records(norm_input)

    # Optionally join verified 4.4 regression-linkage follow_up_escapes (keeping immature/incomplete windows None).
    reg_map = _normalize_regression_linkage_inputs(regression_records, eval_dt=eval_dt)
    if reg_map:
        for rec in norm_input:
            rkey = (rec["repo"].lower(), rec["pr_number"])
            reg_info = reg_map.get(rkey)
            if reg_info is None:
                continue
            merged_dt_rec = _parse_utc_ts(rec["merged_at"], "merged_at") if rec.get("merged_at") else None
            for days in REQUIRED_FOLLOW_UP_WINDOWS:
                hkey = f"{days}d"
                wkey = f"d{days}"
                inc_val = reg_info["follow_up_escapes"].get(hkey)
                cur_val = rec["follow_up_escapes"].get(hkey)
                if wkey in reg_info["incomplete_windows"] and cur_val is not None:
                    raise ProtocolError(
                        f"Conflicting completeness for follow_up_escapes.{hkey} on {rec['repo']}#{rec['pr_number']}"
                    )
                if inc_val is not None:
                    if merged_dt_rec is None:
                        raise ProtocolError(
                            f"Cannot attach follow_up_escapes.{hkey} to unmerged PR {rec['repo']}#{rec['pr_number']}"
                        )
                    if merged_dt_rec + timedelta(days=days) > eval_dt:
                        raise ProtocolError(
                            f"Cannot attach non-null follow_up_escapes.{hkey} to immature PR {rec['repo']}#{rec['pr_number']}"
                        )
                if cur_val is not None and inc_val is not None and cur_val != inc_val:
                    raise ProtocolError(f"Conflicting follow_up_escapes.{hkey} for {rec['repo']}#{rec['pr_number']}")
                if cur_val is None and inc_val is not None:
                    rec["follow_up_escapes"][hkey] = inc_val

    # Normalize & dedupe explicit historical records
    norm_hist = [_normalize_record(raw, protocol, idx) for idx, raw in enumerate(historical_records or [])]
    norm_hist, hist_dupes = _dedupe_records(norm_hist)
    for idx, rec in enumerate(norm_hist):
        if rec["start_ambiguous"]:
            if not _is_demonstrably_historical(rec, start_dt):
                raise ProtocolError(
                    f"historical[{idx}] has an ambiguous draft-to-ready start; provide an explicit ready_for_review_at timestamp"
                )
        else:
            ts_raw = rec["eligible_start_at"] or rec["created_at"]
            if ts_raw is not None and _parse_utc_ts(ts_raw, f"historical[{idx}]") >= start_dt:
                raise ProtocolError("historical input contains a record on or after day_zero_utc")

    enrolled_map = {slug.lower(): cfg for slug, cfg in protocol["enrolled_repositories"]["repositories"].items()}
    excluded_labels = set(protocol["exclusions"]["excluded_labels"])
    elig_cfg = protocol["eligible_starts"]

    eligible: list[dict[str, Any]] = []
    exclusions_by_reason: Counter[str] = Counter()
    separated_historical: list[dict[str, Any]] = []

    for rec in norm_input:
        if rec["start_ambiguous"]:
            # If terminated strictly before day_zero_utc, the start is demonstrably historical.
            if _is_demonstrably_historical(rec, start_dt):
                separated_historical.append(rec)
                continue
            # Cannot claim historical or draft_never_ready without an authoritative first-ready timestamp.
            # Only exclude as post_window if created_at itself is already outside the cutoff.
            created_dt = _parse_utc_ts(rec["created_at"], "record.created_at") if rec["created_at"] else None
            if created_dt is not None and not _within_cutoff(
                created_dt, end_dt=end_dt, eval_dt=eval_dt, window_complete=window_complete
            ):
                exclusions_by_reason["post_window"] += 1
                continue
        else:
            ts_raw = rec["eligible_start_at"] or rec["created_at"]
            rec_dt = _parse_utc_ts(ts_raw, "record.timestamp") if ts_raw else None

            # Strictly separate pre-day-zero historical feasibility data
            if rec_dt is not None and rec_dt < start_dt:
                separated_historical.append(rec)
                continue

            # Enforce half-open [start_utc, end_utc) AND interim as-of cutoff (rec_dt <= eval_dt)
            if rec_dt is not None and not _within_cutoff(rec_dt, end_dt=end_dt, eval_dt=eval_dt, window_complete=window_complete):
                exclusions_by_reason["post_window"] += 1
                continue

        repo_cfg = enrolled_map.get(rec["repo"].lower())
        if elig_cfg["require_enrolled_repository"] and repo_cfg is None:
            exclusions_by_reason["unenrolled_repository"] += 1
            continue
        if elig_cfg["require_primary_exchange_cohort"] and repo_cfg is not None and not repo_cfg["primary_exchange_cohort"]:
            exclusions_by_reason["non_primary_exchange_cohort"] += 1
            continue
        facts = rec.get("collection_evidence") or {}
        frozen = facts.get("start") or {}
        cutoff = end_dt if window_complete else eval_dt
        if frozen.get("protocol_digest") == protocol_digest and frozen.get("window_start") == _fmt_utc_ts(start_dt):
            status = frozen.get("eligibility")
            if status in {"eligible", "observed_non_primary"} and not readiness_exclusion(
                rec, elig_cfg, cutoff, inclusive=not window_complete
            ):
                eligible.append(rec)
                continue
            if status in {"pilot_or_synthetic", "bot_authored", "draft_never_ready", "non_default_base", "trivial_zero_diff"}:
                exclusions_by_reason[status] += 1
                continue
            if status in {"unknown_start", "unknown_base"}:
                rec["complete"] = False
                if status == "unknown_base":
                    rec["is_default_base"] = None
        exclusion = start_exclusion(rec, elig_cfg, excluded_labels, cutoff=cutoff, inclusive=not window_complete)
        if exclusion:
            exclusions_by_reason[exclusion] += 1
            continue

        eligible.append(rec)

    all_historical, cross_hist_dupes = _dedupe_records(norm_hist + separated_historical)

    n_eligible = len(eligible)
    ambiguous_draft_starts_count = sum(1 for r in eligible if r["start_ambiguous"])
    # Censoring at half-open window boundary (or evaluation time if window is still open)
    open_censored: list[dict[str, Any]] = []
    closed_before_clean: list[dict[str, Any]] = []
    merged_prs: list[dict[str, Any]] = []
    cap_reached_count = 0
    clean_by_key: dict[tuple[str, int], bool] = {}
    unknown_outcomes = 0
    exchange_diagnostics: Counter[str] = Counter()
    exchange_failures: Counter[str] = Counter()
    observed_reviewer_buckets: dict[str, Counter[str]] = {}

    for r in eligible:
        key = (r["repo"].lower(), r["pr_number"])
        merged_dt = _parse_utc_ts(r["merged_at"], "merged_at") if r["merged_at"] else None
        closed_dt = _parse_utc_ts(r["closed_at"], "closed_at") if r["closed_at"] else None
        merged_in_cutoff = merged_dt is not None and _within_cutoff(
            merged_dt, end_dt=end_dt, eval_dt=eval_dt, window_complete=window_complete
        )
        closed_in_cutoff = closed_dt is not None and _within_cutoff(
            closed_dt, end_dt=end_dt, eval_dt=eval_dt, window_complete=window_complete
        )

        state = r["state"]
        facts = r.get("collection_evidence")
        if facts is not None:
            cutoff = end_dt if window_complete else eval_dt
            outcome = collection_outcome_at(r, facts, r.get("collected_at"), cutoff, inclusive=not window_complete)
            state = outcome["state"]
            merged_in_cutoff = state == "merged"
            closed_in_cutoff = state == "closed"
            if state == UNKNOWN:
                unknown_outcomes += 1
                r["complete"] = False
            earliest = _parse_utc_ts(r["eligible_start_at"], "eligible_start_at") if r["eligible_start_at"] else None
            if elig_cfg["require_non_draft_start_in_window"]:
                if r["start_ambiguous"]:
                    earliest = None
                elif earliest is not None and r["non_draft_at"]:
                    earliest = max(earliest, _parse_utc_ts(r["non_draft_at"], "non_draft_at"))
            terminal = _parse_utc_ts(outcome["at"], "terminal timestamp") if outcome["at"] else None

            def in_interval(at):
                return (earliest is not None and max(start_dt, earliest) <= at
                        and (terminal is None or at <= terminal)
                        and _within_cutoff(at, end_dt=end_dt, eval_dt=eval_dt, window_complete=window_complete)
                )

            capped = any(in_interval(_parse_utc_ts(item["at"], "checkpoint timestamp"))
                         for item in facts["checkpoints"] if item["at"])
            r["reviewer_attributed"] = any(in_interval(at) for at in r["attributed_review_times"])
            if "exchange_record" in r:
                source = r["exchange_record"]
                has_projection = source["collection_evidence"]["review_exchange"] is not None
                exchange_diagnostics["records_with_evidence" if has_projection else "records_without_projection"] += 1
                frozen = facts.get("start") or {}
                frozen_eligible = (frozen.get("eligibility") == "eligible"
                                   and frozen.get("protocol_digest") == protocol_digest
                                   and frozen.get("window_start") == _fmt_utc_ts(start_dt)
                                   and source["expectation_key"] is not None
                                   and source["expectation_key"][-1] == r["eligible_start_at"])
                expected = expected_reviewers.get(source["expectation_key"]) if frozen_eligible else None
                exchange = EXCHANGE.evaluate(source, r, outcome,
                                             max(start_dt, earliest) if earliest else None, cutoff,
                                             inclusive=not window_complete, expected=expected)
                observed_by_name = {}
                if exchange is not None:
                    primary, observed_reviewers, diagnostics, failures = exchange
                    observed_by_name = {row["reviewer"]: row for row in observed_reviewers}
                    exchange_diagnostics.update(diagnostics)
                    exchange_failures.update(failures)
                    for reviewer in observed_reviewers:
                        bucket = observed_reviewer_buckets.setdefault(reviewer["reviewer"], Counter())
                        bucket["observed_starts"] += 1
                        bucket["first_pass_clean"] += reviewer["first_pass_clean"] is True
                        bucket["eventual_clean"] += reviewer["first_clean_achieved"] is True
                        bucket["unknown_outcomes"] += reviewer["first_clean_achieved"] is None
                    if primary and state != UNKNOWN and frozen_eligible:
                        exchange_diagnostics["verified_sole_reviewer_records"] += 1
                        if r["first_clean_achieved"] is None and r["substantive_exchanges"] is None:
                            for field in ("first_pass_clean", "first_clean_achieved", "first_clean_at",
                                          "substantive_exchanges", "final_coverage_invalidated", "model_cohort"):
                                r[field] = primary[field]
                            # A scoped first clean and final-revision coverage are independent.
                            r["complete"] = (r["source_record_complete"]
                                             and (not primary["first_clean_achieved"] or primary["scope_verified"]
                                                  or primary["final_coverage_invalidated"]))
                elif has_projection:
                    exchange_diagnostics["unusable_projection_records"] += 1
                if expected is None:
                    exchange_diagnostics["unknown_expected_reviewer_records"] += 1
                else:
                    exchange_diagnostics["verified_expected_starts"] += len(expected)
                    exchange_diagnostics["expected_starts_without_result"] += len(set(expected) - observed_by_name.keys())
                    represented = {row["reviewer"].lower() for row in r["reviewer_observations"]}
                    r["reviewer_observations"].extend(
                        observed_by_name.get(name, {
                            "reviewer": name, "model_cohort": UNKNOWN, "head_sha": None,
                            "scope_verified": False, "first_pass_clean": None,
                            "first_clean_achieved": None, "first_clean_at": None,
                            "substantive_exchanges": None, "final_coverage_invalidated": False,
                        }) for name in expected if name not in represented
                    )
                    if len(expected) == 2:
                        r["paired_eligible"] = True
                        expected_observed = [observed_by_name[name] for name in expected if name in observed_by_name]
                        r["same_revision_pair"] = _derive_same_revision_pair(
                            r["head_sha"], r["compromised_pair"], expected_observed,
                        )
                if state in ("closed", "merged") and (
                    r["first_clean_achieved"] is None or r["substantive_exchanges"] is None
                ):
                    r["complete"] = False
        else:
            capped = r["convergence_cap_reached"]
        is_censored = state == "open" or (not merged_in_cutoff and not closed_in_cutoff)
        effective_clean = _is_clean_by_cutoff(
            r["first_clean_achieved"],
            r["first_clean_at"],
            is_censored=is_censored,
            end_dt=end_dt,
            eval_dt=eval_dt,
            window_complete=window_complete,
        )
        clean_by_key[key] = effective_clean

        if is_censored:
            open_censored.append(r)
        elif merged_in_cutoff:
            merged_prs.append(r)
        else:
            if not effective_clean:
                closed_before_clean.append(r)
        if capped:
            cap_reached_count += 1

    attributed_count = sum(1 for r in eligible if r["reviewer_attributed"])
    unattributed_count = n_eligible - attributed_count
    complete_count = sum(1 for r in eligible if r["complete"])
    incomplete_count = n_eligible - complete_count
    censored_keys = {(r["repo"].lower(), r["pr_number"]) for r in open_censored}
    attrition_count = sum(
        1 for r in eligible if (not r["complete"]) or ((r["repo"].lower(), r["pr_number"]) in censored_keys)
    )

    completeness_rate = _rate(complete_count, n_eligible)
    attribution_rate = _rate(attributed_count, n_eligible)
    attrition_rate = _rate(attrition_count, n_eligible)

    # Same-revision pair metrics (derived from verified revision evidence)
    comp_cfg = protocol["completeness_and_sample_size"]
    compromised_pairs = sum(1 for r in eligible if r["compromised_pair"])
    paired_eligible = [r for r in eligible if r["paired_eligible"] and not r["compromised_pair"]]
    same_rev_pairs = sum(1 for r in paired_eligible if r["same_revision_pair"])
    same_rev_pair_rate = _rate(same_rev_pairs, len(paired_eligible))
    paired_meets_min = (
        same_rev_pair_rate >= comp_cfg["min_same_revision_pair_rate"]
        if same_rev_pair_rate is not None
        else None
    )

    # Primary exchange metric (3.1): restrict exchanges-to-clean percentiles to verified clean outcomes
    first_pass_clean_count = sum(
        1
        for r in eligible
        if clean_by_key[(r["repo"].lower(), r["pr_number"])] and r["first_pass_clean"] is True
    )
    eventual_clean_count = sum(
        1 for r in eligible if clean_by_key[(r["repo"].lower(), r["pr_number"])]
    )
    final_coverage_invalidated_count = sum(1 for r in eligible if r["final_coverage_invalidated"])

    included_in_percentiles_keys = {
        (r["repo"].lower(), r["pr_number"])
        for r in eligible
        if clean_by_key[(r["repo"].lower(), r["pr_number"])]
        and r["substantive_exchanges"] is not None
        and r["complete"]
    }
    exchange_values = sorted(
        r["substantive_exchanges"]
        for r in eligible
        if (r["repo"].lower(), r["pr_number"]) in included_in_percentiles_keys
    )
    censored_excluded_from_percentiles = sum(
        1 for r in open_censored if (r["repo"].lower(), r["pr_number"]) not in included_in_percentiles_keys
    )
    closed_before_clean_excluded_from_percentiles = sum(
        1 for r in closed_before_clean if (r["repo"].lower(), r["pr_number"]) not in included_in_percentiles_keys
    )
    unresolved_by_round: Counter[str] = Counter()
    for r in eligible:
        if not clean_by_key[(r["repo"].lower(), r["pr_number"])] and r["unresolved_round"] is not None:
            key = "4+" if r["unresolved_round"] >= 4 else str(r["unresolved_round"])
            unresolved_by_round[key] += 1

    non_substantive_totals = {cls: 0 for cls in NON_SUBSTANTIVE_EVENT_CLASSES}
    for r in eligible:
        for cls in NON_SUBSTANTIVE_EVENT_CLASSES:
            non_substantive_totals[cls] += r["non_substantive_events"][cls]

    # Per-reviewer aggregation (when reviewer_observations are supplied)
    reviewer_buckets: dict[str, dict[str, Any]] = {}
    for r in eligible:
        pr_censored = (r["repo"].lower(), r["pr_number"]) in censored_keys
        for ro in r["reviewer_observations"]:
            rev = ro["reviewer"]
            bucket = reviewer_buckets.setdefault(
                rev,
                {
                    "observations": 0,
                    "first_pass_clean": 0,
                    "eventual_clean": 0,
                    "clean_exchanges": [],
                    "final_coverage_invalidated": 0,
                },
            )
            bucket["observations"] += 1
            ro_clean = _is_clean_by_cutoff(
                ro["first_clean_achieved"],
                ro["first_clean_at"],
                is_censored=pr_censored,
                end_dt=end_dt,
                eval_dt=eval_dt,
                window_complete=window_complete,
            )
            if ro_clean:
                bucket["eventual_clean"] += 1
                if ro["first_pass_clean"] is True:
                    bucket["first_pass_clean"] += 1
                if ro["substantive_exchanges"] is not None:
                    bucket["clean_exchanges"].append(ro["substantive_exchanges"])
            if ro["final_coverage_invalidated"]:
                bucket["final_coverage_invalidated"] += 1

    by_reviewer_summary: dict[str, dict[str, Any]] = {}
    for rev in sorted(reviewer_buckets):
        b = reviewer_buckets[rev]
        vals = sorted(b["clean_exchanges"])
        obs_n = b["observations"]
        by_reviewer_summary[rev] = {
            "eligible_observations": obs_n,
            "evaluated_clean_denominator": len(vals),
            "first_pass_clean_count": b["first_pass_clean"],
            "first_pass_clean_rate": _rate(b["first_pass_clean"], obs_n),
            "eventual_clean_count": b["eventual_clean"],
            "eventual_clean_rate": _rate(b["eventual_clean"], obs_n),
            "median_exchanges": _percentile(vals, 0.50),
            "p90_exchanges": _percentile(vals, 0.90),
            "final_coverage_invalidated_count": b["final_coverage_invalidated"],
        }

    # Matching strata
    min_per_cohort = comp_cfg["min_eligible_starts_per_cohort"]
    by_scope = Counter(r["scope_bucket"] for r in eligible)
    by_risk = Counter(r["risk_tier"] for r in eligible)
    by_policy = Counter(r["policy_cohort"] for r in eligible)
    by_model = Counter(r["model_cohort"] for r in eligible)
    by_repo = Counter(r["repo"] for r in eligible)
    by_reviewer_counts = Counter(ro["reviewer"] for r in eligible for ro in r["reviewer_observations"])

    strata_counts = Counter(
        f"{r['policy_cohort']}|{r['scope_bucket']}|{r['risk_tier']}|{r['model_cohort']}"
        for r in eligible
    )
    cohorts_ready = sum(1 for cnt in strata_counts.values() if cnt >= min_per_cohort)
    cohorts_underpowered = sum(1 for cnt in strata_counts.values() if cnt < min_per_cohort)

    # 7 / 30 / 90-day post-merge follow-up windows (keep immature windows explicitly open!)
    follow_up_windows: dict[str, dict[str, Any]] = {}
    for days in protocol["window"]["follow_up_windows_days"]:
        key = f"{days}d"
        mature = 0
        immature = 0
        mature_evaluated = 0
        mature_unknown = 0
        evaluated_escapes = 0
        for r in merged_prs:
            merged_dt = _parse_utc_ts(r["merged_at"], "merged_at")
            if merged_dt + timedelta(days=days) <= eval_dt:
                mature += 1
                esc = r["follow_up_escapes"].get(key)
                if esc is None:
                    mature_unknown += 1
                else:
                    mature_evaluated += 1
                    evaluated_escapes += esc
            else:
                immature += 1

        if len(merged_prs) == 0:
            win_status = "no_merged_prs"
        elif immature > 0:
            win_status = "open_immature"
        elif mature_unknown > 0:
            win_status = "mature_pending_evaluation"
        else:
            win_status = "complete_mature"

        follow_up_windows[key] = {
            "horizon_days": days,
            "status": win_status,
            "merged_prs_total": len(merged_prs),
            "mature_count": mature,
            "immature_open_count": immature,
            "mature_evaluated_count": mature_evaluated,
            "mature_unknown_count": mature_unknown,
            "evaluated_escapes": evaluated_escapes if mature_evaluated > 0 else None,
            "immature_coerced_to_zero": False,
        }

    # Evaluate inconclusive criteria & safeguards
    inconclusive_reasons: list[dict[str, Any]] = []
    safeguard_breaches: list[dict[str, Any]] = []

    if not window_complete:
        inconclusive_reasons.append(
            {
                "code": "window_incomplete",
                "detail": f"Only {complete_days_elapsed} of {duration_days} complete UTC days elapsed before evaluated_at_utc.",
            }
        )
    if not prerequisites_verified:
        inconclusive_reasons.append(
            {
                "code": "unverified_prerequisites",
                "detail": "Pre-day-zero prerequisites (1.7, 2.7, 2.8) were not verified.",
            }
        )
    if n_eligible < comp_cfg["min_eligible_starts_total"]:
        inconclusive_reasons.append(
            {
                "code": "insufficient_sample_size",
                "detail": f"Eligible starts ({n_eligible}) below minimum ({comp_cfg['min_eligible_starts_total']}).",
            }
        )
    if completeness_rate is None or completeness_rate < comp_cfg["min_record_completeness_rate"]:
        inconclusive_reasons.append(
            {
                "code": "completeness_below_threshold",
                "detail": f"Completeness rate ({completeness_rate}) below minimum ({comp_cfg['min_record_completeness_rate']}).",
            }
        )
    if attribution_rate is None or attribution_rate < comp_cfg["min_reviewer_attribution_rate"]:
        inconclusive_reasons.append(
            {
                "code": "attribution_below_threshold",
                "detail": f"Reviewer attribution rate ({attribution_rate}) below minimum ({comp_cfg['min_reviewer_attribution_rate']}).",
            }
        )
    if attrition_rate is not None and attrition_rate > comp_cfg["max_attrition_rate"]:
        inconclusive_reasons.append(
            {
                "code": "excessive_attrition_or_censoring",
                "detail": f"Combined censoring/incomplete attrition rate ({attrition_rate}) exceeds maximum ({comp_cfg['max_attrition_rate']}).",
            }
        )
    if unexplained_mode_discrepancies > 0:
        inconclusive_reasons.append(
            {
                "code": "unexplained_mode_discrepancies",
                "detail": f"Observed {unexplained_mode_discrepancies} unexplained review-mode discrepancies in window.",
            }
        )
    if coverage_declined:
        safeguard_breaches.append(
            {
                "code": "safeguard_breach",
                "safeguard": "no_coverage_decline",
                "detail": "Final-revision review coverage declined relative to baseline.",
            }
        )
    if escape_increased:
        safeguard_breaches.append(
            {
                "code": "safeguard_breach",
                "safeguard": "no_escape_increase",
                "detail": "Post-merge defect escape rate increased relative to baseline.",
            }
        )

    if safeguard_breaches:
        verdict = "blocked_safeguard"
    elif inconclusive_reasons:
        verdict = "inconclusive"
    else:
        verdict = "ready_for_pilot_comparison"

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "record_kind": REPORT_KIND,
        "protocol_id": protocol["protocol_id"],
        "protocol_version": protocol["protocol_version"],
        "protocol_digest": protocol_digest,
        "baseline_digest": baseline_digest,
        "window": {
            "start_utc": _fmt_utc_ts(start_dt),
            "end_utc": _fmt_utc_ts(end_dt),
            "evaluated_at_utc": _fmt_utc_ts(eval_dt),
            "duration_days": duration_days,
            "complete_days_elapsed": complete_days_elapsed,
            "window_complete": window_complete,
            "timezone": "UTC",
            "boundary_semantics": protocol["window"]["boundary_semantics"],
        },
        "verdict": verdict,
        "inconclusive_reasons": inconclusive_reasons,
        "safeguard_breaches": safeguard_breaches,
        "hypothesis": {
            **protocol["hypothesis"],
            "note": "Prospective baseline establishes comparability and readiness only; 25% exchange reduction remains an untested hypothesis for the pilot phase.",
        },
        "sample_and_completeness": {
            "eligible_starts": n_eligible,
            "min_eligible_starts_total": comp_cfg["min_eligible_starts_total"],
            "exploratory_target_range": list(comp_cfg["exploratory_target_range"]),
            "complete_records": complete_count,
            "incomplete_records": incomplete_count,
            "ambiguous_draft_starts": ambiguous_draft_starts_count,
            "completeness_rate": completeness_rate,
            "reviewer_attributed_records": attributed_count,
            "reviewer_unattributed_records": unattributed_count,
            "attribution_rate": attribution_rate,
            "paired_eligible_records": len(paired_eligible),
            "same_revision_pairs": same_rev_pairs,
            "compromised_pairs_excluded": compromised_pairs,
            "same_revision_pair_rate": same_rev_pair_rate,
            "paired_cohort_meets_min_rate": paired_meets_min,
            "attrition_count": attrition_count,
            "attrition_rate": attrition_rate,
            "input_duplicates_skipped": input_dupes,
        },
        "exclusions": {
            "total": sum(exclusions_by_reason.values()),
            "by_reason": dict(sorted(exclusions_by_reason.items())),
        },
        "censoring": {
            "open_at_window_close": len(open_censored) - unknown_outcomes,
            "outcome_unknown_at_cutoff": unknown_outcomes,
            "censored_rate": _rate(len(open_censored), n_eligible),
            "closed_without_merge_before_clean": len(closed_before_clean),
            "merged_in_window": len(merged_prs),
            "convergence_cap_reached": cap_reached_count,
        },
        "primary_exchange_metric": {
            "metric_id": protocol["primary_exchange_metric"]["metric_id"],
            "eligible_denominator": n_eligible,
            "evaluated_clean_denominator": len(exchange_values),
            "censored_excluded_from_percentiles": censored_excluded_from_percentiles,
            "closed_before_clean_excluded_from_percentiles": closed_before_clean_excluded_from_percentiles,
            "first_pass_clean_count": first_pass_clean_count,
            "first_pass_clean_rate": _rate(first_pass_clean_count, n_eligible),
            "eventual_clean_count": eventual_clean_count,
            "eventual_clean_rate": _rate(eventual_clean_count, n_eligible),
            "median_exchanges": _percentile(exchange_values, 0.50),
            "p90_exchanges": _percentile(exchange_values, 0.90),
            "unresolved_by_round": dict(sorted(unresolved_by_round.items())),
            "final_coverage_invalidated_count": final_coverage_invalidated_count,
            "separated_non_substantive_events": non_substantive_totals,
            "by_reviewer": by_reviewer_summary,
            **({"observed_reviewer_diagnostics": {**exchange_diagnostics, "by_reviewer": observed_reviewer_buckets,
                                                  "failure_categories": exchange_failures}}
               if exchange_diagnostics else {}),
        },
        "matching_strata": {
            "by_repository": dict(sorted(by_repo.items())),
            "by_scope_bucket": dict(sorted(by_scope.items())),
            "by_risk_tier": dict(sorted(by_risk.items())),
            "by_policy_cohort": dict(sorted(by_policy.items())),
            "by_model_cohort": dict(sorted(by_model.items())),
            "by_reviewer": dict(sorted(by_reviewer_counts.items())),
            "min_eligible_starts_per_cohort": min_per_cohort,
            "cohorts_meeting_min_sample": cohorts_ready,
            "cohorts_below_min_sample": cohorts_underpowered,
        },
        "follow_up_windows": follow_up_windows,
        **(
            {
                "regression_linkage_summary": {
                    "records_supplied": len(reg_map),
                    "records_matched_eligible": sum(
                        1 for r in eligible if (r["repo"].lower(), r["pr_number"]) in reg_map
                    ),
                    "probable_links_total": sum(
                        reg_map[(r["repo"].lower(), r["pr_number"])]["probable_total"]
                        for r in eligible
                        if (r["repo"].lower(), r["pr_number"]) in reg_map
                    ),
                    "uncertain_links_total": sum(
                        reg_map[(r["repo"].lower(), r["pr_number"])]["uncertain_total"]
                        for r in eligible
                        if (r["repo"].lower(), r["pr_number"]) in reg_map
                    ),
                    "incomplete_window_prs": sum(
                        1
                        for r in eligible
                        if (r["repo"].lower(), r["pr_number"]) in reg_map
                        and reg_map[(r["repo"].lower(), r["pr_number"])]["incomplete_windows"]
                    ),
                }
            }
            if reg_map
            else {}
        ),
        "quality_safeguards": {
            "prerequisites_verified": prerequisites_verified,
            "unexplained_mode_discrepancies": unexplained_mode_discrepancies,
            "coverage_declined": coverage_declined,
            "escape_increased": escape_increased,
            "convergence_checkpoint_rounds": protocol["quality_safeguards"]["preserve_convergence_checkpoint_rounds"],
            "missing_coverage_stays_incomplete": True,
        },
        "historical_feasibility": {
            **_summarize_historical(all_historical, separated_from_input=len(separated_historical)),
            "duplicates_skipped": hist_dupes + cross_hist_dupes,
        },
    }
    report["report_digest"] = _canonical_digest(report)
    return report


def _render_validate_markdown(protocol: dict[str, Any], digest: str) -> str:
    repos = protocol["enrolled_repositories"]["repositories"]
    primary = sum(1 for cfg in repos.values() if cfg["primary_exchange_cohort"])
    lines = [
        f"# Observation Protocol Validation (`{protocol['protocol_id']}` v{protocol['protocol_version']})",
        "",
        f"- **Status:** `{protocol['status']}`",
        f"- **Protocol digest:** `{digest}`",
        f"- **Window:** {protocol['window']['duration_days']} complete {protocol['window']['timezone']} days (`{protocol['window']['boundary_semantics']}`)",
        f"- **Enrolled repositories:** {len(repos)} total ({primary} primary exchange cohort, {len(repos) - primary} observed non-primary; implicit enrollment disabled)",
        f"- **Minimum sample / completeness:** >= {protocol['completeness_and_sample_size']['min_eligible_starts_total']} eligible starts, >= {protocol['completeness_and_sample_size']['min_record_completeness_rate']:.0%} completeness, >= {protocol['completeness_and_sample_size']['min_reviewer_attribution_rate']:.0%} reviewer attribution, <= {protocol['completeness_and_sample_size']['max_attrition_rate']:.0%} attrition",
        f"- **Hypothesis:** `{protocol['hypothesis']['id']}` (`{protocol['hypothesis']['status']}`, target {protocol['hypothesis']['target_relative_reduction']:.0%} relative reduction)",
        f"- **Follow-up horizons:** {', '.join(f'{d}d' for d in protocol['window']['follow_up_windows_days'])} (immature windows stay open)",
    ]
    return "\n".join(lines) + "\n"


def _render_baseline_markdown(baseline: dict[str, Any]) -> str:
    win = baseline["window"]
    ready = baseline["pre_day_zero_readiness"]
    hist = baseline["historical_feasibility"]
    lines = [
        f"# Observation Baseline Manifest (`{baseline['protocol_id']}` v{baseline['protocol_version']})",
        "",
        f"- **Baseline digest:** `{baseline['baseline_digest']}` (protocol `{baseline['protocol_digest']}`)",
        f"- **UTC window:** `{win['start_utc']}` to `{win['end_utc']}` ({win['duration_days']} complete UTC days, `{win['boundary_semantics']}`)",
        f"- **Ready to start clock:** `{ready['ready_to_start_clock']}` ({len(ready['verified'])} verified, {len(ready['unverified'])} unverified prerequisites)",
        f"- **Enrolled repositories:** {baseline['enrolled_repositories']['total']} ({len(baseline['enrolled_repositories']['primary_exchange_cohort'])} primary exchange cohort)",
        f"- **Hypothesis:** `{baseline['hypothesis']['id']}` (`{baseline['hypothesis']['status']}`, {baseline['hypothesis']['target_relative_reduction']:.0%} reduction treated as hypothesis)",
        f"- **Historical feasibility (separate):** {hist['total_records']} record(s) (`{hist['role']}`)",
    ]
    return "\n".join(lines) + "\n"


def _render_report_markdown(report: dict[str, Any]) -> str:
    win = report["window"]
    sc = report["sample_and_completeness"]
    pm = report["primary_exchange_metric"]
    cens = report["censoring"]
    hist = report["historical_feasibility"]
    lines = [
        f"# 30-Day Observation Report (`{report['protocol_id']}` v{report['protocol_version']})",
        "",
        f"- **Verdict:** `{report['verdict']}`",
        f"- **Report digest:** `{report['report_digest']}` (protocol `{report['protocol_digest']}`)",
        f"- **UTC window:** `{win['start_utc']}` to `{win['end_utc']}` (evaluated `{win['evaluated_at_utc']}`, {win['complete_days_elapsed']}/{win['duration_days']} complete UTC days, `window_complete={win['window_complete']}`)",
        f"- **Hypothesis:** `{report['hypothesis']['id']}` (`{report['hypothesis']['status']}`, target {report['hypothesis']['target_relative_reduction']:.0%} relative reduction)",
        "",
        "## Sample, completeness, and censoring",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Eligible starts | {sc['eligible_starts']} (min {sc['min_eligible_starts_total']}) |",
        f"| Excluded records | {report['exclusions']['total']} |",
        f"| Complete records | {sc['complete_records']} / {sc['eligible_starts']} ({sc['completeness_rate']}) |",
        f"| Reviewer attributed | {sc['reviewer_attributed_records']} / {sc['eligible_starts']} ({sc['attribution_rate']}) |",
        f"| Open / right-censored at close | {cens['open_at_window_close']} ({cens['censored_rate']}) |",
        f"| Closed before clean | {cens['closed_without_merge_before_clean']} |",
        f"| Combined attrition | {sc['attrition_count']} ({sc['attrition_rate']}) |",
        "",
        "## Primary exchange metric (3.1)",
        "",
        f"- **First-pass clean (0 extra exchanges):** {pm['first_pass_clean_count']} / {pm['eligible_denominator']} ({pm['first_pass_clean_rate']})",
        f"- **Eventual clean:** {pm['eventual_clean_count']} / {pm['eligible_denominator']} ({pm['eventual_clean_rate']})",
        f"- **Median / p90 exchanges (verified clean n={pm['evaluated_clean_denominator']}):** {pm['median_exchanges']} / {pm['p90_exchanges']}",
        f"- **Final coverage invalidated after uncovered change:** {pm['final_coverage_invalidated_count']}",
        "",
        "## Post-merge follow-up windows (7 / 30 / 90 days)",
        "",
        "| Horizon | Status | Mature | Immature (open) | Evaluated escapes |",
        "| --- | --- | --- | --- | --- |",
    ]
    for key in ("7d", "30d", "90d"):
        fw = report["follow_up_windows"][key]
        lines.append(
            f"| {key} | `{fw['status']}` | {fw['mature_count']} | {fw['immature_open_count']} | {fw['evaluated_escapes']} |"
        )
    if isinstance(report.get("regression_linkage_summary"), dict):
        rls = report["regression_linkage_summary"]
        lines.extend(
            [
                "",
                f"- **Regression linkage joined:** {rls['records_matched_eligible']}/{rls['records_supplied']} record(s) "
                f"(probable={rls['probable_links_total']}, uncertain={rls['uncertain_links_total']}, "
                f"incomplete_window_prs={rls['incomplete_window_prs']})",
            ]
        )
    if "observed_reviewer_diagnostics" in pm:
        diagnostics = pm["observed_reviewer_diagnostics"]
        lines.extend([
            "", "## Observed reviewer evidence", "",
            f"- Observed reviewer starts: {diagnostics.get('observed_starts', 0)} "
            f"({diagnostics.get('unknown_outcomes', 0)} unknown outcomes).",
            f"- PRs missing verified reviewer expectations: {diagnostics.get('unknown_expected_reviewer_records', 0)}.",
            f"- Verified expected starts without a result: {diagnostics.get('expected_starts_without_result', 0)}.",
        ])
    lines.extend(
        [
            "",
            f"## Historical feasibility (kept separate): {hist['total_records']} record(s) (`{hist['role']}`)",
        ]
    )
    if report["inconclusive_reasons"]:
        lines.extend(["", "## Inconclusive reasons", ""])
        for item in report["inconclusive_reasons"]:
            lines.append(f"- `{item['code']}`: {item['detail']}")
    if report["safeguard_breaches"]:
        lines.extend(["", "## Safeguard breaches", ""])
        for item in report["safeguard_breaches"]:
            lines.append(f"- `{item['safeguard']}`: {item['detail']}")
    return "\n".join(lines) + "\n"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate the 30-day observation protocol, generate a day-zero baseline, or generate a 30-day report."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate the versioned observation protocol.")
    p_val.add_argument("--protocol", default="policy/observation-protocol.json", help="Path to observation protocol JSON.")
    p_val.add_argument("--catalog", help="Optional path to policy/catalog.json for cross-checking enrolled repositories.")
    p_val.add_argument("--format", choices=("json", "markdown"), default="json")

    p_base = sub.add_parser("baseline", help="Generate a frozen day-zero baseline manifest with exact UTC boundaries.")
    p_base.add_argument("--protocol", default="policy/observation-protocol.json", help="Path to observation protocol JSON.")
    p_base.add_argument("--catalog", help="Optional path to policy/catalog.json for cross-checking.")
    p_base.add_argument("--day-zero", required=True, help="Exact day-zero UTC timestamp (ISO-8601 UTC).")
    p_base.add_argument("--prerequisites", help="Optional JSON file mapping prerequisite IDs (1.7, 2.7, 2.8) to verification status.")
    p_base.add_argument("--historical", help="Optional pre-day-zero historical feasibility records (JSON or JSONL).")
    p_base.add_argument("--require-prerequisites", action="store_true", help="Exit 2 if any pre-day-zero prerequisite is unverified.")
    p_base.add_argument("--format", choices=("json", "markdown"), default="json")

    p_rep = sub.add_parser("report", help="Generate a 30-day observation report from sanitized PR records.")
    p_rep.add_argument("--protocol", default="policy/observation-protocol.json", help="Path to observation protocol JSON.")
    p_rep.add_argument("--catalog", help="Optional path to policy/catalog.json for cross-checking.")
    p_rep.add_argument("--baseline", help="Optional day-zero baseline manifest JSON (supplies day_zero_utc and readiness).")
    p_rep.add_argument("--day-zero", help="Exact day-zero UTC timestamp (required if --baseline is omitted).")
    p_rep.add_argument("--evaluated-at", required=True, help="Exact evaluation UTC timestamp (ISO-8601 UTC).")
    p_rep.add_argument("--records", required=True, help="Path to prospective PR records (JSON, combined fixture envelope, or JSONL).")
    p_rep.add_argument("--regressions", help="Optional regression-linkage.py v1 JSON/JSONL or observation-escapes envelope to populate follow_up_escapes.")
    p_rep.add_argument("--reviewer-expectations", help="Optional private, independently verified reviewer expectations bound to exact delivery starts.")
    p_rep.add_argument("--historical", help="Optional separate historical feasibility records (JSON or JSONL).")
    p_rep.add_argument("--prerequisites", help="Optional JSON file mapping prerequisite IDs (1.7, 2.7, 2.8) to verification status.")
    p_rep.add_argument("--unexplained-mode-discrepancies", type=int, default=0, help="Count of unexplained review-mode discrepancies in window.")
    p_rep.add_argument("--coverage-declined", action="store_true", help="Flag a final-revision coverage decline safeguard breach.")
    p_rep.add_argument("--escape-increased", action="store_true", help="Flag a post-merge defect escape increase safeguard breach.")
    p_rep.add_argument("--fail-on-inconclusive", action="store_true", help="Exit 2 if verdict is inconclusive or blocked_safeguard.")
    p_rep.add_argument("--format", choices=("json", "markdown"), default="json")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        catalog = _read_json(args.catalog, "catalog") if getattr(args, "catalog", None) else None
        raw_protocol = _read_json(args.protocol, "protocol")
        protocol = validate_protocol(raw_protocol, catalog=catalog)

        if args.command == "validate":
            digest = _canonical_digest(protocol)
            if args.format == "markdown":
                sys.stdout.write(_render_validate_markdown(protocol, digest))
            else:
                out = {
                    "valid": True,
                    "protocol_id": protocol["protocol_id"],
                    "protocol_version": protocol["protocol_version"],
                    "status": protocol["status"],
                    "protocol_digest": digest,
                    "enrolled_repositories": len(protocol["enrolled_repositories"]["repositories"]),
                }
                sys.stdout.write(json.dumps(out, indent=2) + "\n")
            return 0

        if args.command == "baseline":
            prereqs = _read_json(args.prerequisites, "prerequisites") if args.prerequisites else None
            hist = _read_records_file(args.historical, "historical") if args.historical else None
            baseline = build_baseline(
                protocol,
                day_zero_utc=args.day_zero,
                prerequisites_status=prereqs,
                historical_records=hist,
            )
            if args.format == "markdown":
                sys.stdout.write(_render_baseline_markdown(baseline))
            else:
                sys.stdout.write(json.dumps(baseline, indent=2) + "\n")
            if args.require_prerequisites and not baseline["pre_day_zero_readiness"]["ready_to_start_clock"]:
                return 2
            return 0

        if args.command == "report":
            baseline_digest = None
            prerequisites_verified = False
            day_zero = args.day_zero
            if args.baseline:
                base_doc = verify_baseline_manifest(_read_json(args.baseline, "baseline"), protocol)
                base_win = _require_dict(base_doc.get("window"), "baseline.window")
                base_day_zero = base_win.get("start_utc")
                if day_zero is not None:
                    if _parse_utc_ts(day_zero, "day_zero") != _parse_utc_ts(base_day_zero, "baseline.window.start_utc"):
                        raise ProtocolError("--day-zero conflicts with baseline.window.start_utc")
                day_zero = base_day_zero
                baseline_digest = base_doc.get("baseline_digest")
                readiness = _require_dict(base_doc.get("pre_day_zero_readiness"), "baseline.pre_day_zero_readiness")
                ready_flag = _require_bool(readiness.get("ready_to_start_clock"), "baseline.pre_day_zero_readiness.ready_to_start_clock")
                verified_list = _require_list(readiness.get("verified"), "baseline.pre_day_zero_readiness.verified")
                unverified_list = _require_list(readiness.get("unverified"), "baseline.pre_day_zero_readiness.unverified")
                verified_ids: set[str] = set()
                for v_idx, item in enumerate(verified_list):
                    v_obj = _require_dict(item, f"baseline.pre_day_zero_readiness.verified[{v_idx}]")
                    if _require_bool(v_obj.get("verified"), f"baseline.pre_day_zero_readiness.verified[{v_idx}].verified"):
                        verified_ids.add(_require_str(v_obj.get("id"), f"baseline.pre_day_zero_readiness.verified[{v_idx}].id", max_len=32))
                for u_idx, item in enumerate(unverified_list):
                    _require_dict(item, f"baseline.pre_day_zero_readiness.unverified[{u_idx}]")
                required_ids = {req["id"] for req in protocol["pre_day_zero_prerequisites"]}
                prerequisites_verified = ready_flag and required_ids.issubset(verified_ids) and len(unverified_list) == 0
            if args.prerequisites:
                prereqs = _read_json(args.prerequisites, "prerequisites")
                supplemental_verified, _, _ = _evaluate_prerequisites(protocol, prereqs)
                if args.baseline:
                    if not prerequisites_verified and supplemental_verified:
                        raise ProtocolError("cannot override unverified baseline prerequisites with --prerequisites")
                    prerequisites_verified = prerequisites_verified and supplemental_verified
                else:
                    prerequisites_verified = supplemental_verified
            if not day_zero:
                raise ProtocolError("Either --day-zero or --baseline must be provided")

            records, envelope_hist = _read_records_bundle(args.records, "records")
            explicit_hist = _read_records_file(args.historical, "historical") if args.historical else []
            combined_hist = envelope_hist + explicit_hist
            reg_input: Any = None
            if args.regressions:
                try:
                    reg_input = _read_json(args.regressions, "regressions")
                except ProtocolError:
                    reg_input = _read_records_file(args.regressions, "regressions")
            report = build_report(
                protocol,
                day_zero_utc=day_zero,
                evaluated_at_utc=args.evaluated_at,
                records=records,
                historical_records=combined_hist or None,
                regression_records=reg_input,
                reviewer_expectations=(_read_json(args.reviewer_expectations, "reviewer_expectations")
                                       if args.reviewer_expectations else None),
                prerequisites_verified=prerequisites_verified,
                unexplained_mode_discrepancies=args.unexplained_mode_discrepancies,
                coverage_declined=args.coverage_declined,
                escape_increased=args.escape_increased,
                baseline_digest=baseline_digest,
            )
            if args.format == "markdown":
                sys.stdout.write(_render_report_markdown(report))
            else:
                sys.stdout.write(json.dumps(report, indent=2) + "\n")
            if args.fail_on_inconclusive and report["verdict"] != "ready_for_pilot_comparison":
                return 2
            return 0

        raise ProtocolError("Unsupported command")
    except (ProtocolError, DR.PolicyError, DR.DuplicateKeyError, RP.CatalogError, ValueError, OSError) as exc:
        detail = INV.sanitize_detail(str(exc)) or "invalid observation protocol input"
        sys.stderr.write(f"error: {detail}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
