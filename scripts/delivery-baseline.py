#!/usr/bin/env python3
"""Build versioned delivery baseline records (4.1) and timing/overhead breakdowns (4.2).

Reuses `scripts/review-evidence.py` for revision-bound review evidence and at-merge
reconstruction, and optionally joins `scripts/inventory-rules.py` policy snapshots by
reference. Never emits raw PR or comment text, local filesystem paths, tokens, or
session IDs. Unknown or inaccessible inputs stay explicitly `unknown` rather than
being coerced to `0` or `false`.

Deferred items per mv2sa/.github#46:
- 4.3 (cost accounting): explicit placeholder `{ "status": "deferred", "deferred_item": "4.3" }`.
- 4.4 (7/30/90-day regression linkage): captures cheap existing issue/cross-reference
  links by reference while marking 7/30/90-day windows `not_evaluated` (`deferred_4_4`).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from functools import lru_cache
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
from typing import Any


SCHEMA_VERSION = 1
RECORD_KIND = "delivery_baseline"
COLLECTION_EVIDENCE_TRUST_VERSION = 2
UNKNOWN = "unknown"
EARLIEST_UTC = datetime.min.replace(tzinfo=timezone.utc)
PRIOR_CHECKS_CAP = 15
PROVENANCE_RUN_LOOKUP_CAP = 100
MAX_INPUT_FILE_BYTES = 50 * 1024 * 1024

REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]+$")
OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
SAFE_API_PATH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./?=&%-]*$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")

TOKEN_LEAK_RE = re.compile(
    r"(?:\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,})\b|\bBearer\s+[A-Za-z0-9._~+/=-]{16,})"
)
PATH_LEAK_RE = re.compile(r"(?:/Users/|/home/|[A-Za-z]:\\)[^\s\"']+")
SESSION_LEAK_RE = re.compile(r"\b(?:ses|msg)_[A-Za-z0-9_-]{8,}\b")
SAFE_MODEL_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,79}$")

ALLOWED_AUTHORSHIP_MODES = frozenset({"ai_assisted", "manual_only", "unknown"})
ALLOWED_TELEMETRY_STATUSES = frozenset({"auto_collected", "partial", "manual_declared", "missing"})
ALLOWED_MISSING_REASONS = frozenset({
    "no_local_db",
    "external_client",
    "multi_machine",
    "pre_tooling_session",
    "telemetry_unavailable",
})
ALLOWED_CHANGE_KINDS = frozenset({
    "initial",
    "fix_round",
    "feature_update",
    "base_sync",
    "docs_only",
    "manual_edit",
})
ALLOWED_DEV_ROLES = frozenset({
    "primary_author",
    "fix_round",
    "architect_escalation",
    "recon_explorer",
    "visual_artist",
    "test_author",
    "docs_author",
    "human_manual",
    "other",
})
ALLOWED_EFFORTS = frozenset({"low", "medium", "high", "xhigh", "unknown"})
ALLOWED_INTERNAL_REVIEW_MODES = frozenset({
    "none",
    "self_review",
    "independent_subagent",
    "independent_fresh_session",
    "independent_human_local",
    "mixed",
    "unknown",
})
ALLOWED_INTERNAL_REVIEW_STRATEGIES = frozenset({
    "none",
    "single_pass_code",
    "single_pass_security",
    "dual_code_and_security",
    "bounded_2pass",
    "sibling_sweep",
    "custom",
    "unknown",
})

OWNER_HOLD_LABELS = frozenset({
    "human:tradeoff-review",
    "needs:clarification",
    "needs:evidence",
    "needs:issue",
})
OWNER_HOLD_CLEAR_LABELS = frozenset({
    "human:tradeoff-approved",
})
GITHUB_PASSING_CHECK_CONCLUSIONS = frozenset({"success", "neutral", "skipped"})
MAX_ISSUE_NUMBER = 2_147_483_647
OWNER_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})

MANUAL_REVIEW_CMD_RE = re.compile(
    r"(?:^|\n)\s*(?:/review(?:\s+retry|\b)|@coderabbitai\s+review\b|@heydeer\s+review\b|@codeant-ai:\s*review\b)",
    re.IGNORECASE,
)

ISSUE_REF_RE = re.compile(
    r"\b(?P<rel>fixes|fixed|fix|closes|closed|close|resolves|resolved|resolve|part\s+of|refs|ref)\s+"
    r"(?:(?P<url>https://github\.com/(?P<url_repo>[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+)/issues/(?P<url_num>\d+))"
    r"|(?:(?P<slug>[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+)?#(?P<num>\d+)))\b",
    re.IGNORECASE,
)

REVIEW_BOT_APP_SLUGS = frozenset({
    "coderabbitai",
    "sourcery-ai",
    "heydeer",
    "codeant-ai",
    "copilot-pull-request-reviewer",
})
REVIEW_BOT_CHECK_NAMES = (
    "coderabbit",
    "sourcery",
    "heydeer",
    "codeant",
    "copilot",
    "spell decomposer",
)
GOVERNANCE_CHECK_PREFIXES = (
    "provenance /",
    "pr intake",
    "intake /",
)

# Priority order for the disjoint PR timeline partition (highest first).
BUCKET_PRIORITY = (
    "active_agent_work",
    "owner_wait",
    "ci_wait",
    "review_wait",
    "correction_wait",
    "merge_wait",
    "unknown",
)

STATE_RANK = {
    "merged": 3,
    "closed": 2,
    "open": 1,
}


def _load_review_evidence_module():
    script_path = Path(__file__).resolve().parent / "review-evidence.py"
    spec = importlib.util.spec_from_file_location("_mv2sa_review_evidence", script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load sibling module {script_path.name}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


REV = _load_review_evidence_module()


# ---------------------------------------------------------------------------
# Sanitization, validation, and timestamp helpers
# ---------------------------------------------------------------------------

def sanitize_detail(text: str | None, max_len: int = 160) -> str | None:
    if not text:
        return None
    cleaned = " ".join(str(text).split())
    cleaned = TOKEN_LEAK_RE.sub("<redacted-token>", cleaned)
    cleaned = PATH_LEAK_RE.sub("<redacted-path>", cleaned)
    cleaned = SESSION_LEAK_RE.sub("<redacted-id>", cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    return cleaned or None


def has_privacy_leak(value: Any) -> bool:
    if isinstance(value, str):
        return bool(
            TOKEN_LEAK_RE.search(value)
            or PATH_LEAK_RE.search(value)
            or SESSION_LEAK_RE.search(value)
        )
    if isinstance(value, list):
        return any(has_privacy_leak(item) for item in value)
    if isinstance(value, dict):
        return any(has_privacy_leak(k) or has_privacy_leak(v) for k, v in value.items())
    return False


def validate_repo_slug(repo: str) -> str:
    if not isinstance(repo, str) or not REPO_SLUG_RE.fullmatch(repo) or repo.endswith(("/.", "/..")) or ".." in repo:
        raise ValueError(f"Invalid repository slug '{repo}': expected <owner>/<repo>")
    return repo


def parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    if raw.endswith("Z") or raw.endswith("z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            return None
        return dt.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def fmt_ts(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    utc = dt.astimezone(timezone.utc)
    if utc.microsecond:
        return utc.isoformat().replace("+00:00", "Z")
    return utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def _delta_us(start: datetime, end: datetime) -> int:
    delta = end - start
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def _us_to_seconds(us: int) -> int | float:
    if us % 1_000_000 == 0:
        return us // 1_000_000
    # Full 6-decimal microsecond precision preserves exact sum invariants for ISO-8601 timestamps.
    return round(us / 1_000_000, 6)


def merge_intervals(intervals: list[tuple[datetime, datetime]]) -> list[tuple[datetime, datetime]]:
    valid = sorted((s, e) for s, e in intervals if e > s)
    if not valid:
        return []
    merged: list[tuple[datetime, datetime]] = [valid[0]]
    for start, end in valid[1:]:
        prev_s, prev_e = merged[-1]
        if start <= prev_e:
            if end > prev_e:
                merged[-1] = (prev_s, end)
        else:
            merged.append((start, end))
    return merged


def clip_intervals(
    intervals: list[tuple[datetime, datetime]],
    lo: datetime,
    hi: datetime,
) -> list[tuple[datetime, datetime]]:
    if hi <= lo:
        return []
    clipped: list[tuple[datetime, datetime]] = []
    for s, e in intervals:
        cs = s if s > lo else lo
        ce = e if e < hi else hi
        if ce > cs:
            clipped.append((cs, ce))
    return merge_intervals(clipped)


def sum_intervals_us(intervals: list[tuple[datetime, datetime]]) -> int:
    return sum(_delta_us(s, e) for s, e in merge_intervals(intervals))


def subtract_intervals(
    base: list[tuple[datetime, datetime]],
    sub: list[tuple[datetime, datetime]],
) -> list[tuple[datetime, datetime]]:
    """Subtract merged `sub` intervals from merged `base` intervals."""
    b_merged = merge_intervals(base)
    s_merged = merge_intervals(sub)
    if not b_merged or not s_merged:
        return b_merged
    out: list[tuple[datetime, datetime]] = []
    for bs, be in b_merged:
        cur = bs
        for ss, se in s_merged:
            if se <= cur:
                continue
            if ss >= be:
                break
            if ss > cur:
                out.append((cur, ss))
            if se > cur:
                cur = se
            if cur >= be:
                break
        if cur < be:
            out.append((cur, be))
    return out


def _norm_app(val: Any) -> str:
    if not isinstance(val, str):
        return ""
    return val.strip().lower().removesuffix("[bot]")


def _check_app_keys(attempt: dict[str, Any]) -> tuple[str | int, ...]:
    app_id = attempt.get("app_id")
    return (attempt["app"], app_id) if app_id is not None else (attempt["app"],)


def _sanitize_check_name(raw_name: Any, missing_data: list[dict[str, Any]] | None = None) -> str:
    if not isinstance(raw_name, str) or not raw_name.strip():
        return UNKNOWN
    if has_privacy_leak(raw_name):
        if missing_data is not None:
            missing_data.append({
                "section": "verification",
                "field": "check_name",
                "reason": "privacy_leak_redacted",
                "detail": None,
            })
        return f"redacted:{_hash_short(raw_name)}"
    return sanitize_detail(raw_name, max_len=160) or UNKNOWN


def _percentile(values: list[int | float], p: float) -> int | float | None:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        val = ordered[0]
        return int(val) if isinstance(val, int) or float(val).is_integer() else round(float(val), 6)
    idx = (len(ordered) - 1) * p
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        val = ordered[lo]
    else:
        val = ordered[lo] + (ordered[hi] - ordered[lo]) * (idx - lo)
    return int(val) if float(val).is_integer() else round(float(val), 6)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _positive_id(value: Any) -> int | None:
    return value if _is_int(value) and value > 0 else None


def _is_bot_actor(actor: dict[str, Any] | None) -> bool:
    if not isinstance(actor, dict):
        return False
    if actor.get("type") == "Bot":
        return True
    login = str(actor.get("login") or "").lower()
    return login.endswith("[bot]") or login == "copilot"


def _actor_login(actor: dict[str, Any] | None) -> str | None:
    if not isinstance(actor, dict):
        return None
    login = actor.get("login")
    return login if isinstance(login, str) and login else None


# ---------------------------------------------------------------------------
# Intra-record deduplication helpers
# ---------------------------------------------------------------------------

def _hash_short(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:12]


def dedupe_reviews(reviews: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    seen: dict[Any, dict[str, Any]] = {}
    dups = 0
    for rev in reviews:
        if not isinstance(rev, dict):
            continue
        rid = rev.get("id")
        if _is_int(rid):
            key: Any = ("id", rid)
        else:
            key = (
                "composite",
                _actor_login(rev.get("user")),
                rev.get("commit_id"),
                rev.get("submitted_at"),
                rev.get("state"),
            )
        if key in seen:
            dups += 1
        else:
            seen[key] = rev
    ordered = sorted(
        seen.values(),
        key=lambda r: (str(r.get("submitted_at") or ""), r.get("id") if _is_int(r.get("id")) else 0),
    )
    return ordered, dups


def dedupe_comments(comments: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    seen: dict[Any, dict[str, Any]] = {}
    dups = 0
    for c in comments:
        if not isinstance(c, dict):
            continue
        cid = c.get("id")
        if _is_int(cid):
            key: Any = ("id", cid)
        else:
            key = (
                "composite",
                _actor_login(c.get("user")),
                c.get("created_at"),
                _hash_short(str(c.get("body") or "")),
            )
        if key in seen:
            dups += 1
        else:
            seen[key] = c
    ordered = sorted(
        seen.values(),
        key=lambda c: (str(c.get("created_at") or ""), c.get("id") if _is_int(c.get("id")) else 0),
    )
    return ordered, dups


def dedupe_statuses(statuses: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    seen: dict[Any, dict[str, Any]] = {}
    dups = 0
    for st in statuses:
        if not isinstance(st, dict):
            continue
        sid = st.get("id")
        if _is_int(sid):
            key: Any = ("id", sid)
        else:
            key = (
                "composite",
                st.get("context"),
                st.get("state"),
                st.get("created_at"),
                st.get("description"),
            )
        if key in seen:
            dups += 1
        else:
            seen[key] = st
    ordered = sorted(
        seen.values(),
        key=lambda s: (str(s.get("created_at") or ""), s.get("id") if _is_int(s.get("id")) else 0),
    )
    return ordered, dups


def dedupe_check_runs(check_runs: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    seen: dict[Any, dict[str, Any]] = {}
    dups = 0
    for cr in check_runs:
        if not isinstance(cr, dict):
            continue
        cid = _positive_id(cr.get("id"))
        if cid is not None:
            key: Any = ("id", cid)
        else:
            app = cr["app"] if isinstance(cr.get("app"), dict) else {}
            key = (
                "composite",
                cr.get("head_sha"),
                cr.get("name"),
                _positive_id(app.get("id")) or _norm_app(app.get("slug")),
                cr.get("started_at"),
                cr.get("completed_at"),
                cr.get("conclusion"),
            )
        if key in seen:
            dups += 1
        else:
            seen[key] = cr
    ordered = sorted(
        seen.values(),
        key=lambda c: (
            parse_ts(c.get("started_at")) or parse_ts(c.get("completed_at")) or EARLIEST_UTC,
            _positive_id(c.get("id")) or 0,
        ),
    )
    return ordered, dups


def dedupe_commits(commits: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    seen: dict[str, dict[str, Any]] = {}
    dups = 0
    order: list[str] = []
    for cm in commits:
        if not isinstance(cm, dict):
            continue
        sha = cm.get("sha")
        if not isinstance(sha, str) or not sha:
            continue
        if sha in seen:
            dups += 1
        else:
            seen[sha] = cm
            order.append(sha)
    return [seen[s] for s in order], dups


def _event_timestamp(ev: dict[str, Any]) -> str | None:
    for key in ("created_at", "submitted_at"):
        val = ev.get(key)
        if isinstance(val, str) and val:
            return val
    committer = ev.get("committer")
    if isinstance(committer, dict) and isinstance(committer.get("date"), str) and committer["date"]:
        return committer["date"]
    author = ev.get("author")
    if isinstance(author, dict) and isinstance(author.get("date"), str) and author["date"]:
        return author["date"]
    return None


def _event_dedupe_key(
    ev: dict[str, Any],
) -> tuple[str, str, Any, Any, Any, Any, Any, Any]:
    """Always returns an 8-tuple for consistent deduplication keying."""
    etype = str(ev.get("event") or UNKNOWN)
    eid = ev.get("id")
    ts = _event_timestamp(ev)
    if etype == "committed":
        sha = ev.get("sha") or ev.get("commit_id")
        return ("committed", "sha", sha, ts, None, None, None, None)
    if etype == "cross-referenced":
        issue = (ev.get("source") or {}).get("issue") or {}
        repo = (issue.get("repository") or {}).get("full_name") or issue.get("repository_url")
        return ("cross-referenced", "source", repo, issue.get("number"), ts, None, None, None)
    if _is_int(eid):
        return (etype, "id", eid, None, None, None, None, None)
    actor = _actor_login(ev.get("actor") or ev.get("user"))
    label = (ev.get("label") or {}).get("name")
    req_rev = _actor_login(ev.get("requested_reviewer"))
    sha = ev.get("commit_id") or ev.get("sha")
    return (etype, "composite", actor, ts, label, req_rev, sha, ev.get("state"))


def dedupe_events(
    issue_events: list[dict[str, Any]],
    timeline_events: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int]:
    """Merge /issues/{n}/events and /issues/{n}/timeline without duplicating shared events."""
    seen: dict[tuple[Any, ...], dict[str, Any]] = {}
    dups = 0
    for ev in list(issue_events) + list(timeline_events):
        if not isinstance(ev, dict):
            continue
        key = _event_dedupe_key(ev)
        if key in seen:
            dups += 1
            # Prefer the richer record (e.g., timeline may include actor/source fields).
            if len(ev) > len(seen[key]):
                seen[key] = ev
        else:
            seen[key] = ev
    ordered = sorted(
        seen.values(),
        key=lambda e: (str(_event_timestamp(e) or ""), e.get("id") if _is_int(e.get("id")) else 0, str(e.get("event") or "")),
    )
    return ordered, dups


# ---------------------------------------------------------------------------
# Authorship extraction from pr-provenance:v1 (author_claimed, allowlisted)
# ---------------------------------------------------------------------------

def _safe_model_token(val: Any) -> str:
    if (
        isinstance(val, str)
        and val
        and SAFE_MODEL_TOKEN_RE.fullmatch(val)
        and not has_privacy_leak(val)
    ):
        return val
    return UNKNOWN


def _fmt_model_ref(ref: Any) -> str | None:
    if not isinstance(ref, dict):
        return None
    p_str = _safe_model_token(ref.get("provider"))
    m_str = _safe_model_token(ref.get("model"))
    effort = ref.get("effort")
    e_str = effort if isinstance(effort, str) and effort in ALLOWED_EFFORTS else UNKNOWN
    if p_str == UNKNOWN and m_str == UNKNOWN:
        return UNKNOWN
    return f"{p_str}/{m_str}#{e_str}"


def extract_authorship(
    pr_body: str | None,
    pr_head_sha: str | None,
    pr_author_type: str | None,
    reconstruction: dict[str, Any],
    missing_data: list[dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Parse allowlisted authorship metadata from pr-provenance:v1 without emitting raw PR text."""
    body_meta = REV.body_provenance(pr_body)
    blocks, unterminated = REV._blocks(REV._strip_fences(pr_body or ""))

    view = (
        reconstruction.get("atMerge")
        if reconstruction.get("merged")
        else reconstruction.get("atClose") or reconstruction.get("latest")
    ) or {}
    prov_status = view.get("provenance") or {}
    exemptions = reconstruction.get("exemptions") or []
    is_exempt = any(e.get("context") == REV.PROVENANCE_CONTEXT for e in exemptions)

    status_digest = prov_status.get("digest")
    if is_exempt:
        witness_status = "exempt"
    elif status_digest:
        if body_meta["digest"] == status_digest:
            witness_status = "verified"
        else:
            witness_status = "mismatch"
            missing_data.append({
                "section": "authorship",
                "field": "provenance_witness",
                "reason": "digest_mismatch",
                "detail": f"status={status_digest} body={body_meta['digest'] or body_meta['status']}",
            })
    elif prov_status:
        witness_status = "unfinalized"
    else:
        witness_status = "absent"

    base_out: dict[str, Any] = {
        "trust": "author_claimed",
        "pr_author_type": pr_author_type or UNKNOWN,
        "body_status": body_meta["status"],
        "body_digest": body_meta["digest"],
        "witness_status": witness_status,
        "witness_digest": status_digest,
        "authorship_mode": UNKNOWN,
        "telemetry_status": UNKNOWN,
        "missing_reason": None,
        "head_sha_claimed": None,
        "head_matches_pr": None,
        "change_kind": UNKNOWN,
        "recorded_at": None,
        "development": [],
        "internal_review": {
            "mode": UNKNOWN,
            "strategy": UNKNOWN,
            "pass_count": 0,
            "succeeded_models": [],
        },
        "coarse_tokens_present": False,
        "claimed_revisions_count": 0,
        "context_status": "absent",
        "context_digest": None,
        "context_witness_status": "not_applicable",
        "context": None,
    }

    if unterminated or body_meta["status"] != "present" or len(blocks) != 1:
        reason = f"body_block_{body_meta['status']}"
        if not is_exempt and pr_author_type != "Bot":
            missing_data.append({
                "section": "authorship",
                "field": "pr_provenance_v1",
                "reason": reason,
                "detail": None,
            })
        return base_out, []

    try:
        payload = json.loads(blocks[0])
    except (ValueError, TypeError, RecursionError):
        base_out["body_status"] = "invalid"
        missing_data.append({
            "section": "authorship",
            "field": "pr_provenance_v1",
            "reason": "invalid_json",
            "detail": None,
        })
        return base_out, []

    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        base_out["body_status"] = "invalid"
        missing_data.append({
            "section": "authorship",
            "field": "pr_provenance_v1",
            "reason": "unsupported_schema_version",
            "detail": None,
        })
        return base_out, []

    core_current = payload.get("current") if isinstance(payload.get("current"), dict) else {}
    raw_context_revisions = payload.get("revisions")
    expected_context_revisions: dict[str, str] = {}
    core_revisions_valid = isinstance(raw_context_revisions, list) and len(raw_context_revisions) <= 64
    if core_revisions_valid:
        for item in raw_context_revisions:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("head_sha"), str)
                or not REV.SHA_RE.fullmatch(item["head_sha"])
                or not REV._context_timestamp(item.get("recorded_at"))
                or item["head_sha"] in expected_context_revisions
            ):
                core_revisions_valid = False
                break
            expected_context_revisions[item["head_sha"]] = item["recorded_at"]
    context_meta = REV.body_provenance_context(pr_body)
    if context_meta["status"] == "present":
        core_head = core_current.get("head_sha")
        core_recorded_at = core_current.get("recorded_at")
        if not core_revisions_valid:
            context_meta = {
                "status": "invalid",
                "digest": None,
                "payload": None,
                "errors": ["context cannot be joined to valid pr-provenance:v1 revision snapshots"],
            }
        elif (
            not isinstance(core_head, str)
            or not REV.SHA_RE.fullmatch(core_head)
            or core_head != pr_head_sha
            or not REV._context_timestamp(core_recorded_at)
        ):
            context_meta = {
                "status": "invalid",
                "digest": None,
                "payload": None,
                "errors": ["context cannot be joined to a valid pr-provenance:v1 current snapshot"],
            }
        else:
            context_errors = REV.validate_provenance_context(
                context_meta["payload"],
                expected_head_sha=core_head,
                expected_recorded_at=core_recorded_at,
                expected_revision_records=expected_context_revisions,
            )
            if context_errors:
                context_meta = {
                    "status": "invalid",
                    "digest": None,
                    "payload": None,
                    "errors": context_errors,
                }
    base_out["context_status"] = context_meta["status"]
    base_out["context_digest"] = context_meta["digest"]
    if context_meta["status"] == "present":
        base_out["context_witness_status"] = "author_claimed_unwitnessed"
        base_out["context"] = context_meta["payload"]
    elif context_meta["status"] not in ("absent",):
        base_out["context_witness_status"] = "invalid"
        missing_data.append({
            "section": "authorship",
            "field": "pr_provenance_context_v1",
            "reason": f"context_block_{context_meta['status']}",
            "detail": None,
        })

    if has_privacy_leak(payload):
        missing_data.append({
            "section": "authorship",
            "field": "pr_provenance_v1",
            "reason": "privacy_leak_detected",
            "detail": "Redacted sensitive pattern in author-claimed provenance payload.",
        })

    def _allowed_str(val: Any, allowed: frozenset[str], field: str, default: str | None = UNKNOWN) -> str | None:
        if val is None:
            return default
        if isinstance(val, str) and val in allowed:
            return val
        missing_data.append({
            "section": "authorship",
            "field": field,
            "reason": "malformed_provenance_field",
            "detail": f"expected allowed string for {field}",
        })
        return default

    base_out["authorship_mode"] = _allowed_str(payload.get("authorship_mode"), ALLOWED_AUTHORSHIP_MODES, "authorship_mode", UNKNOWN)
    base_out["telemetry_status"] = _allowed_str(payload.get("telemetry_status"), ALLOWED_TELEMETRY_STATUSES, "telemetry_status", UNKNOWN)
    base_out["missing_reason"] = _allowed_str(payload.get("missing_reason"), ALLOWED_MISSING_REASONS, "missing_reason", None)
    if base_out["telemetry_status"] in ("partial", "missing"):
        missing_data.append({
            "section": "authorship",
            "field": "telemetry_status",
            "reason": base_out["missing_reason"] or base_out["telemetry_status"],
            "detail": None,
        })

    raw_current = payload.get("current")
    if raw_current is not None and not isinstance(raw_current, dict):
        missing_data.append({
            "section": "authorship",
            "field": "current",
            "reason": "malformed_provenance_field",
            "detail": "expected object for current",
        })
    current = raw_current if isinstance(raw_current, dict) else {}
    claimed_head = current.get("head_sha")
    if isinstance(claimed_head, str) and SHA_RE.fullmatch(claimed_head):
        base_out["head_sha_claimed"] = claimed_head
        if pr_head_sha:
            base_out["head_matches_pr"] = claimed_head == pr_head_sha
            if claimed_head != pr_head_sha:
                missing_data.append({
                    "section": "authorship",
                    "field": "current.head_sha",
                    "reason": "provenance_head_mismatch",
                    "detail": f"claimed={claimed_head[:7]} pr={pr_head_sha[:7]}",
                })
    elif claimed_head is not None:
        missing_data.append({
            "section": "authorship",
            "field": "current.head_sha",
            "reason": "malformed_provenance_field",
            "detail": "expected 40-hex head_sha",
        })

    base_out["change_kind"] = _allowed_str(current.get("change_kind"), ALLOWED_CHANGE_KINDS, "current.change_kind", UNKNOWN)
    raw_cur_rec = current.get("recorded_at")
    rec_dt = parse_ts(raw_cur_rec)
    if raw_cur_rec is not None and rec_dt is None:
        missing_data.append({
            "section": "authorship",
            "field": "current.recorded_at",
            "reason": "malformed_provenance_timestamp",
            "detail": None,
        })
    base_out["recorded_at"] = fmt_ts(rec_dt)

    raw_dev = current.get("development")
    if raw_dev is not None and not isinstance(raw_dev, list):
        missing_data.append({
            "section": "authorship",
            "field": "current.development",
            "reason": "malformed_provenance_field",
            "detail": "expected array for current.development",
        })
    dev_out: list[dict[str, Any]] = []
    for entry in (raw_dev if isinstance(raw_dev, list) else []):
        if not isinstance(entry, dict):
            missing_data.append({
                "section": "authorship",
                "field": "current.development[]",
                "reason": "malformed_provenance_field",
                "detail": "expected object entry",
            })
            continue
        raw_att = entry.get("attempts")
        if raw_att is not None and not isinstance(raw_att, list):
            missing_data.append({
                "section": "authorship",
                "field": "current.development[].attempts",
                "reason": "malformed_provenance_field",
                "detail": "expected array for attempts",
            })
        attempts = raw_att if isinstance(raw_att, list) else []
        raw_suc = entry.get("succeeded")
        if raw_suc is not None and not isinstance(raw_suc, list):
            missing_data.append({
                "section": "authorship",
                "field": "current.development[].succeeded",
                "reason": "malformed_provenance_field",
                "detail": "expected array for succeeded",
            })
        succeeded_refs = [
            m for m in (_fmt_model_ref(s) for s in (raw_suc if isinstance(raw_suc, list) else [])) if m
        ]
        role_val = entry.get("role")
        actor_val = entry.get("actor_type")
        dev_out.append({
            "role": role_val if isinstance(role_val, str) and role_val in ALLOWED_DEV_ROLES else UNKNOWN,
            "actor_type": actor_val if isinstance(actor_val, str) and actor_val in ("ai", "human", "hybrid", "unknown") else UNKNOWN,
            "succeeded_models": sorted(set(succeeded_refs)),
            "attempts_count": len(attempts),
            "failed_attempts": sum(1 for a in attempts if isinstance(a, dict) and a.get("outcome") == "failed"),
        })
    base_out["development"] = dev_out

    raw_ir = current.get("internal_review")
    if raw_ir is not None and not isinstance(raw_ir, dict):
        missing_data.append({
            "section": "authorship",
            "field": "current.internal_review",
            "reason": "malformed_provenance_field",
            "detail": "expected object for internal_review",
        })
    ir = raw_ir if isinstance(raw_ir, dict) else {}
    raw_passes = ir.get("passes")
    if raw_passes is not None and not isinstance(raw_passes, list):
        missing_data.append({
            "section": "authorship",
            "field": "current.internal_review.passes",
            "reason": "malformed_provenance_field",
            "detail": "expected array for passes",
        })
    ir_passes = raw_passes if isinstance(raw_passes, list) else []
    ir_models: set[str] = set()
    for p in ir_passes:
        if not isinstance(p, dict):
            missing_data.append({
                "section": "authorship",
                "field": "current.internal_review.passes[]",
                "reason": "malformed_provenance_field",
                "detail": "expected object entry",
            })
            continue
        # Per pr-intake.yml / PROVENANCE.md, internal_review.passes[].succeeded is a single nullable ModelRef
        # (also tolerate a list defensively for any legacy producer).
        psuc = p.get("succeeded")
        if isinstance(psuc, dict):
            m = _fmt_model_ref(psuc)
            if m:
                ir_models.add(m)
        elif isinstance(psuc, list):
            for s in psuc:
                m = _fmt_model_ref(s)
                if m:
                    ir_models.add(m)
        elif psuc is not None:
            missing_data.append({
                "section": "authorship",
                "field": "current.internal_review.passes[].succeeded",
                "reason": "malformed_provenance_field",
                "detail": "expected ModelRef object or null",
            })
    base_out["internal_review"] = {
        "mode": _allowed_str(ir.get("mode"), ALLOWED_INTERNAL_REVIEW_MODES, "current.internal_review.mode", UNKNOWN),
        "strategy": _allowed_str(ir.get("strategy"), ALLOWED_INTERNAL_REVIEW_STRATEGIES, "current.internal_review.strategy", UNKNOWN),
        "pass_count": len(ir_passes),
        "succeeded_models": sorted(ir_models),
    }

    ct = current.get("coarse_tokens")
    base_out["coarse_tokens_present"] = bool(isinstance(ct, dict) and ct.get("granularity") == "1k")

    raw_revs = payload.get("revisions")
    if raw_revs is not None and not isinstance(raw_revs, list):
        missing_data.append({
            "section": "authorship",
            "field": "revisions",
            "reason": "malformed_provenance_field",
            "detail": "expected array for revisions",
        })
    claimed_revisions: list[dict[str, Any]] = []
    for rev in (raw_revs if isinstance(raw_revs, list) else []):
        if not isinstance(rev, dict):
            continue
        h = rev.get("head_sha")
        if not isinstance(h, str) or not SHA_RE.fullmatch(h):
            continue
        mb = rev.get("merge_base_sha")
        rck = rev.get("change_kind")
        rmode = rev.get("internal_review_mode")
        raw_rev_rec = rev.get("recorded_at")
        rev_rec_dt = parse_ts(raw_rev_rec)
        if raw_rev_rec is not None and rev_rec_dt is None:
            missing_data.append({
                "section": "authorship",
                "field": f"revisions[{h[:7]}].recorded_at",
                "reason": "malformed_provenance_timestamp",
                "detail": None,
            })
        claimed_revisions.append({
            "head_sha": h,
            "merge_base_sha": mb if isinstance(mb, str) and SHA_RE.fullmatch(mb) else None,
            "change_kind": rck if isinstance(rck, str) and rck in ALLOWED_CHANGE_KINDS else UNKNOWN,
            "recorded_at": fmt_ts(rev_rec_dt),
            "internal_review_mode": rmode if isinstance(rmode, str) and rmode in ALLOWED_INTERNAL_REVIEW_MODES else UNKNOWN,
        })
    if base_out["head_sha_claimed"]:
        mb_cur = current.get("merge_base_sha")
        claimed_revisions.append({
            "head_sha": base_out["head_sha_claimed"],
            "merge_base_sha": mb_cur if isinstance(mb_cur, str) and SHA_RE.fullmatch(mb_cur) else None,
            "change_kind": base_out["change_kind"],
            "recorded_at": base_out["recorded_at"],
            "internal_review_mode": base_out["internal_review"]["mode"],
        })
    base_out["claimed_revisions_count"] = len(claimed_revisions)
    return base_out, claimed_revisions


# ---------------------------------------------------------------------------
# Review evidence collection from payloads (reusing review-evidence.py)
# ---------------------------------------------------------------------------

def _verify_merge_base_from_commit(
    merge_commit_obj: dict[str, Any] | None,
    head: str | None,
    pr_commits: int | None,
    pr_base_sha: str | None,
) -> str | None:
    """Pure equivalent of review-evidence.py._merge_base_sha over a pre-fetched commit dict."""
    if not isinstance(merge_commit_obj, dict) or not head:
        return None
    parents = merge_commit_obj.get("parents")
    if not isinstance(parents, list) or not parents or not isinstance(parents[0], dict):
        return None
    parent0 = parents[0].get("sha")
    if not isinstance(parent0, str) or not parent0:
        return None
    if len(parents) >= 2 and isinstance(parents[1], dict) and parents[1].get("sha") == head:
        return parent0
    if len(parents) == 1:
        if pr_commits == 1:
            return parent0
        if _is_int(pr_commits) and pr_commits > 1 and pr_base_sha and parent0 == pr_base_sha:
            return parent0
    return None


def _resolve_bot_login(review_bot: str | None, central_reviewer: dict[str, Any] | None) -> str | None:
    configured = REV._trusted_review_bot(review_bot)
    if configured:
        return configured
    if isinstance(central_reviewer, dict) and central_reviewer.get("status") == "configured":
        login = REV._trusted_review_bot(central_reviewer.get("login"))
        if login:
            return login
    return None


def _trusted_review_comment_publishers(review_bot: str | None) -> set[str]:
    login = REV._trusted_review_bot(review_bot)
    return {login.lower()} if login else set()


def _comment_edited_at(comment: dict[str, Any]) -> str | None:
    submitted = comment.get("created_at")
    edited_at = comment.get("_graphql_last_edited_at") or comment.get("last_edited_at")
    if isinstance(edited_at, str) and edited_at:
        return edited_at
    updated_at = comment.get("updated_at")
    if (
        isinstance(submitted, str)
        and isinstance(updated_at, str)
        and updated_at != submitted
    ):
        return updated_at
    return None


def _comment_with_edit_status(
    comment: dict[str, Any],
    statuses: dict[str, str | None] | None,
    status_available: bool,
) -> dict[str, Any]:
    node_id = comment.get("node_id")
    known = False
    last_edited_at = None
    if status_available and isinstance(node_id, str) and statuses is not None:
        known = node_id in statuses
        last_edited_at = statuses.get(node_id) if known else None
    elif comment.get("_commentEditStatusKnown") is True:
        # Offline replay fixtures may carry an explicit per-comment edit attestation.
        known = True
        last_edited_at = comment.get("_commentLastEditedAt")
    return dict(
        comment,
        _commentEditStatusKnown=known,
        _commentLastEditedAt=last_edited_at,
    )


def _parse_trusted_review_comment_meta(
    comment: dict[str, Any],
    trusted_bots: set[str],
) -> tuple[str, str | None, dict[str, Any] | None, str]:
    """Validate a hosted review comment marker identically for evidence collection and live SHA discovery."""
    user = comment.get("user") if isinstance(comment, dict) else None
    login = user.get("login") if isinstance(user, dict) else None
    if not isinstance(login, str) or login.lower() not in trusted_bots:
        return "none", None, None, ""
    body = (comment.get("body") or "").replace("\r\n", "\n")
    if not body.startswith("<h3>Code Review Summary</h3>"):
        return "none", None, None, body
    match = re.search(r"<!-- pr-review-(meta|advisory) (\{[^\n]*\}) -->\s*$", body)
    if not match:
        return "none", None, None, body
    try:
        meta = json.loads(match[2])
        if not REV._valid_review_meta(meta):
            return "invalid", match[1], None, body
    except (json.JSONDecodeError, RecursionError, KeyError, TypeError):
        return "invalid", match[1], None, body
    return "ok", match[1], meta, body


def _review_comment_lanes(marker, meta, trigger):
    benchmark = None
    if meta.get("benchmark") or trigger == "benchmark":
        benchmark = True
    elif _is_int(meta.get("schemaVersion")) and meta["schemaVersion"] >= 2:
        benchmark = False
    return {"advisory": marker == "advisory", "benchmark": benchmark}


def _review_claim_digest(marker, meta, provenance):
    """Fingerprint the structured publication markers without retaining comment text."""
    if provenance == "":
        return None  # The provenance parser could not establish a structured claim.
    try:
        canonical = json.dumps((marker, meta, provenance), sort_keys=True, separators=(",", ":"))
    except (RecursionError, ValueError):
        return None
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def collect_review_evidence_from_payloads(
    repo: str,
    number: int,
    pr: dict[str, Any],
    reviews: list[dict[str, Any]],
    comments: list[dict[str, Any]],
    statuses: list[dict[str, Any]],
    events: list[dict[str, Any]],
    *,
    review_bot: str | None = None,
    comment_edit_statuses: dict[str, str | None] | None = None,
    comment_edit_statuses_available: bool = False,
    merge_commit_obj: dict[str, Any] | None = None,
    merge_base_sha: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build normalized review-evidence & at-merge reconstruction reusing review-evidence.py."""
    trusted_bots = _trusted_review_comment_publishers(review_bot)
    rows: list[dict[str, Any]] = []
    dismissed: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    invalid: list[dict[str, Any]] = []
    wrappers: list[dict[str, Any]] = []
    unresolved_wrappers: list[dict[str, Any]] = []

    for review in reviews:
        user = review.get("user") or {}
        if user.get("type") != "Bot" or review.get("state") == "PENDING":
            continue
        login = user.get("login")
        if REV._matches_inline_wrapper(review):
            entry = dict(
                actor=login,
                head=review.get("commit_id"),
                id=review.get("id"),
                submitted=review.get("submitted_at"),
            )
            (wrappers if login in trusted_bots else unresolved_wrappers).append(entry)
            continue
        if review.get("state") == "DISMISSED":
            dismissed.append(dict(
                source="review",
                actor=login,
                head=review.get("commit_id"),
                id=review.get("id"),
                submitted=review.get("submitted_at"),
                state="DISMISSED",
            ))
            continue
        if (
            login == "copilot-pull-request-reviewer[bot]"
            and review.get("state") == "COMMENTED"
            and REV.UNABLE.match((review.get("body") or "").strip())
        ):
            failures.append(dict(
                actor=login,
                head=review.get("commit_id"),
                id=review.get("id"),
                submitted=review.get("submitted_at"),
                kind="unable_to_review",
            ))
            continue
        rows.append(dict(
            source="review",
            actor=login,
            head=review.get("commit_id"),
            id=review.get("id"),
            submitted=review.get("submitted_at"),
            state=review.get("state"),
        ))

    for comment in comments:
        if not isinstance(comment, dict):
            continue
        body = comment.get("body")
        if not isinstance(body, str):
            body = ""
        publisher = (comment.get("user") or {}).get("login")
        if not isinstance(publisher, str) or publisher.lower() not in trusted_bots:
            continue
        node_id = comment.get("node_id")
        if comment_edit_statuses_available:
            annotated_comment = _comment_with_edit_status(
                comment, comment_edit_statuses, True
            )
        else:
            annotated_comment = dict(
                comment,
                _commentEditStatusKnown=comment.get("_commentEditStatusKnown") is True,
                _commentLastEditedAt=(
                    comment.get("_commentLastEditedAt")
                    if comment.get("_commentEditStatusKnown") is True else None
                ),
            )
        status_known = annotated_comment["_commentEditStatusKnown"]
        last_edited_at = annotated_comment["_commentLastEditedAt"]
        recognizable = REV._recognizable_review_report(body)
        independently_identified_receipt = REV._independently_identified_receipt(body)
        if not REV._comment_is_unedited(annotated_comment):
            if recognizable or (
                not independently_identified_receipt
                and REV._comment_has_edit_signal(annotated_comment)
            ):
                edited_at = (
                    last_edited_at
                    if isinstance(last_edited_at, str) and last_edited_at
                    else _comment_edited_at(comment)
                )
                verified_edit = parse_ts(last_edited_at) if status_known else None
                claim_digest = None
                submitted = comment.get("created_at")
                if (not status_known and not edited_at and isinstance(submitted, str)
                        and comment.get("updated_at") == submitted):
                    # Check for a changed claim without trusting this read on its own.
                    _, marker, meta, normalized_body = _parse_trusted_review_comment_meta(comment, trusted_bots)
                    if meta is not None:
                        claim_digest = _review_claim_digest(marker, meta, REV._comment_provenance(normalized_body))
                invalid.append(dict(
                    id=comment.get("id"),
                    actor="custom",
                    submitted=submitted,
                    **({"editedAt": edited_at} if edited_at else {}),
                    **({"verifiedEditAt": fmt_ts(verified_edit)} if verified_edit else {}),
                    **({"claimDigest": claim_digest} if claim_digest is not None else {}),
                    reason=(
                        "edited_publisher_comment"
                        if status_known else "comment_edit_status_unavailable"
                    ),
                ))
            continue
        status, marker_kind, meta, body = _parse_trusted_review_comment_meta(comment, trusted_bots)
        if status == "none":
            if recognizable:
                invalid.append(dict(
                    id=comment.get("id"),
                    actor="custom",
                    submitted=comment.get("created_at"),
                    reason="malformed_review_meta",
                ))
            continue
        if status == "invalid" or meta is None:
            submitted = comment.get("created_at")
            edited_at = _comment_edited_at(comment)
            invalid.append(dict(
                id=comment.get("id"),
                actor="custom",
                submitted=submitted,
                **({"editedAt": edited_at} if isinstance(edited_at, str) and edited_at else {}),
                reason="malformed_review_meta",
            ))
            continue
        head, verdict = meta["head"], meta["verdict"]
        prov: Any = REV._comment_provenance(body)
        claim_digest = _review_claim_digest(marker_kind, meta, prov)
        path = REV.route(prov, meta)
        bound = prov if path["status"] == "present" else {}
        trigger = bound.get("trigger")
        cov = REV._normalized_coverage(meta, bound)
        row: dict[str, Any] = dict(
            source="comment",
            actor="custom",
            head=head,
            id=comment.get("id"),
            base=meta.get("base"),
            baseSha=meta.get("baseSha"),
            submitted=comment.get("created_at"),
            model=meta.get("succeededModel"),
            state=verdict,
            round=meta.get("round"),
            mode=meta.get("mode"),
            kind=meta.get("kind"),
            reviewedPaths=meta.get("reviewedPaths"),
            reviewedPathsSource=meta.get("reviewedPathsSource"),
            **_review_comment_lanes(marker_kind, meta, trigger),
            **({"claimDigest": claim_digest} if claim_digest is not None else {}),
            provenance=path["status"],
            route=path,
        )
        invalid_route = path["status"] not in ("absent", "present")
        unbound_route = (
            path["status"] == "present"
            and not REV._positive_decision_route_valid(row)
        )
        if invalid_route or unbound_route:
            edited_at = _comment_edited_at(comment)
            invalid.append(dict(
                id=comment.get("id"),
                actor="custom",
                submitted=comment.get("created_at"),
                # The unedited workflow marker still establishes the lane when the route is invalid.
                advisory=row["advisory"],
                benchmark=row["benchmark"],
                **({"claimDigest": claim_digest} if claim_digest is not None else {}),
                **({"editedAt": edited_at} if edited_at else {}),
                reason=(
                    f"invalid_review_provenance_{path['status']}"
                    if invalid_route else "unbound_review_provenance"
                ),
            ))
        if cov is not None:
            row["coverage"] = cov
        if bound.get("handled_comment_id"):
            row["handledCommentId"] = bound["handled_comment_id"]
        if trigger:
            row["trigger"] = trigger
        rows.append(row)

    head_sha = (pr.get("head") or {}).get("sha")
    base_ref = (pr.get("base") or {}).get("ref")
    base_sha = (pr.get("base") or {}).get("sha")
    for row in rows:
        row["current"] = row["head"] == head_sha
        if row["current"] and row["actor"] == "custom":
            row["current"] = (
                row["base"] == base_ref and row["baseSha"] == base_sha
                if row["base"] and row["baseSha"] and base_ref and base_sha
                else None
            )

    verified_merge_base = merge_base_sha
    if verified_merge_base is None and pr.get("merged_at") and merge_commit_obj is not None:
        verified_merge_base = _verify_merge_base_from_commit(
            merge_commit_obj,
            head_sha,
            pr.get("commits"),
            base_sha,
        )

    evidence = dict(
        repo=repo,
        number=number,
        head=head_sha,
        baseRef=base_ref,
        baseSha=base_sha,
        createdAt=pr.get("created_at"),
        commits=pr.get("commits"),
        labels=[
            lbl["name"]
            for lbl in (pr.get("labels") or [])
            if isinstance(lbl, dict) and isinstance(lbl.get("name"), str) and lbl["name"].startswith("reviewer:")
        ],
        state=pr.get("state"),
        merged=bool(pr.get("merged_at")),
        mergedAt=pr.get("merged_at"),
        mergeCommit=pr.get("merge_commit_sha"),
        mergeBaseSha=verified_merge_base,
        authorType=(pr.get("user") or {}).get("type"),
        body=REV.body_provenance(pr.get("body")),
        revisions=REV.revisions(rows, head_sha),
        dismissedReviews=dismissed,
        hostedWrappers=wrappers,
        unresolvedWrappers=unresolved_wrappers,
        failures=failures,
        invalid=invalid,
        evidence=rows,
    )

    # Filter statuses and events to ones with valid timestamps so review-evidence.reconstruct never crashes.
    safe_statuses = [s for s in statuses if isinstance(s.get("created_at"), str) and s["created_at"]]
    safe_label_events = [
        e for e in events
        if isinstance(e.get("created_at"), str)
        and e["created_at"]
        and e.get("event") in ("labeled", "unlabeled", "review_dismissed", "base_ref_changed")
    ]
    reconstruction = REV.reconstruct(evidence, safe_statuses, safe_label_events)
    return evidence, reconstruction


def _technical_approval_eligible(row: dict[str, Any]) -> bool:
    """Require a current, complete, provenance-bound full custom approval."""
    if not isinstance(row, dict):
        return False
    return (
        row.get("source") == "comment"
        and row.get("actor") == "custom"
        and row.get("current") is True
        and row.get("advisory") is False
        and row.get("benchmark") is False
        and row.get("trigger") != "benchmark"
        and row.get("mode") == "full"
        and row.get("coverage") == "COMPLETE"
        and row.get("provenance") == "present"
        and row.get("kind") is None
        and REV.approved(row)
    )


def summarize_review_evidence(
    evidence: dict[str, Any],
    reconstruction: dict[str, Any],
    central_reviewer: dict[str, Any] | None,
    *,
    include_cap_clear_eligibility: bool = False,
) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    for row in sorted(evidence.get("evidence") or [], key=lambda r: (str(r.get("submitted") or ""), str(r.get("source")), r.get("id") or 0)):
        path = row.get("route") or {}
        succeeded = path.get("succeeded") if path.get("status") == "present" else None
        attempts = path.get("attempts") or []
        declared_raw = row.get("model")
        declared_model = (
            declared_raw
            if isinstance(declared_raw, str) and SAFE_MODEL_TOKEN_RE.fullmatch(declared_raw) and not has_privacy_leak(declared_raw)
            else None
        )
        entry = {
            "source": row["source"],
            "id": row["id"],
            "actor": row["actor"],
            "head": row["head"],
            "base_ref": row.get("base") if isinstance(row.get("base"), str) else None,
            "base_sha": row.get("baseSha") if isinstance(row.get("baseSha"), str) and SHA_RE.fullmatch(row["baseSha"]) else None,
            "submitted": row["submitted"],
            "state": row["state"],
            "current": row.get("current"),
            "advisory": bool(row.get("advisory")),
            "round": row.get("round"),
            "mode": row.get("mode"),
            "trigger": row.get("trigger"),
            "benchmark": row.get("benchmark"),
            "coverage": row.get("coverage"),
            "provenance_status": row.get("provenance"),
            "succeeded_model": _fmt_model_ref(succeeded) if (path.get("status") == "present" and succeeded) else None,
            "declared_model": declared_model,
            "fallback": path.get("fallback") if path else None,
            "failed_attempts": sum(1 for a in attempts if a.get("outcome") == "failed"),
        }
        if include_cap_clear_eligibility:
            entry["technical_approval_eligible"] = _technical_approval_eligible(row)
        entries.append(entry)

    view = (
        reconstruction.get("atMerge")
        if reconstruction.get("merged")
        else reconstruction.get("atClose") or reconstruction.get("latest")
    ) or {}
    scope_label = (
        "at_merge"
        if reconstruction.get("merged")
        else "at_close"
        if reconstruction.get("atClose")
        else "latest"
    )
    return {
        "trust": "platform_verified",
        "central_reviewer": central_reviewer,
        "entries": entries,
        "failures": list(evidence.get("failures") or []),
        "invalid": list(evidence.get("invalid") or []),
        "dismissed_refs": [
            {"id": d.get("id"), "actor": d.get("actor"), "head": d.get("head"), "submitted": d.get("submitted")}
            for d in (evidence.get("dismissedReviews") or [])
        ],
        "hosted_wrappers_count": len(evidence.get("hostedWrappers") or []),
        "unresolved_wrappers_count": len(evidence.get("unresolvedWrappers") or []),
        "at_merge_summary": {
            "scope": scope_label,
            "approved_on_final": view.get("approvedOnFinal"),
            "final_revision_refs": [
                {
                    "source": r.get("source"),
                    "id": r.get("id"),
                    "actor": r.get("actor"),
                    "state": r.get("state"),
                    "current": r.get("current"),
                    "advisory": bool(r.get("advisory")),
                }
                for r in (view.get("finalRevision") or [])
            ],
            "stale_approval_refs": list(view.get("staleApprovals") or []),
            "exemptions": list(reconstruction.get("exemptions") or []),
            "missing": list(reconstruction.get("missing") or []),
            "absent_gates": list(reconstruction.get("absentGates") or []),
            "changed_since_merge": list(reconstruction.get("changedSinceMerge") or []),
        },
    }


# ---------------------------------------------------------------------------
# Policy join by reference (from inventory-rules.py snapshot)
# ---------------------------------------------------------------------------

def join_policy_reference(
    repo: str,
    pr: dict[str, Any],
    reconstruction: dict[str, Any],
    inventory: dict[str, Any] | None,
    missing_data: list[dict[str, Any]],
) -> dict[str, Any]:
    view = (
        reconstruction.get("atMerge")
        if reconstruction.get("merged")
        else reconstruction.get("atClose") or reconstruction.get("latest")
    ) or {}
    reviewer_labels = sorted(
        lbl["name"]
        for lbl in (pr.get("labels") or [])
        if isinstance(lbl, dict) and isinstance(lbl.get("name"), str) and lbl["name"].startswith("reviewer:")
    )
    observed_gates = {
        "review_gate_present": bool(view.get("gate")),
        "provenance_gate_present": bool(view.get("provenance")),
    }

    base_out: dict[str, Any] = {
        "status": "missing",
        "ref": None,
        "observed_gates": observed_gates,
        "observed_reviewer_labels": reviewer_labels,
        "branch_protection_status": UNKNOWN,
        "required_checks": UNKNOWN,
        "copilot_status": UNKNOWN,
        "provenance_policy": UNKNOWN,
        "reviewer_mode": UNKNOWN,
        "workflow_pin_summary": UNKNOWN,
        "pinned_workflows": [],
        "inventory_unknowns": [],
    }

    if inventory is None:
        base_out["status"] = "partial" if (observed_gates["review_gate_present"] or observed_gates["provenance_gate_present"] or reviewer_labels) else "missing"
        missing_data.append({
            "section": "policy",
            "field": "repository_inventory",
            "reason": "not_provided",
            "detail": "Pass --inventory <inventory-rules.json> to link repository rules by reference.",
        })
        return base_out

    if not isinstance(inventory, dict) or not isinstance(inventory.get("repositories"), list):
        base_out["status"] = "missing"
        missing_data.append({
            "section": "policy",
            "field": "repository_inventory",
            "reason": "invalid_inventory_format",
            "detail": None,
        })
        return base_out

    target_lower = repo.lower()
    matched = next(
        (r for r in inventory["repositories"] if isinstance(r, dict) and str(r.get("repo") or "").lower() == target_lower),
        None,
    )
    if matched is None:
        base_out["status"] = "partial" if (observed_gates["review_gate_present"] or observed_gates["provenance_gate_present"]) else "missing"
        missing_data.append({
            "section": "policy",
            "field": "repository_inventory",
            "reason": "repo_not_in_inventory",
            "detail": repo,
        })
        return base_out

    inv_default_branch = matched.get("default_branch") if isinstance(matched.get("default_branch"), str) and matched.get("default_branch") else None
    pr_base_ref = (pr.get("base") or {}).get("ref")
    branch_scope_match = (
        pr_base_ref == inv_default_branch
        if (isinstance(pr_base_ref, str) and pr_base_ref and inv_default_branch)
        else False
    )

    if branch_scope_match:
        bp = matched.get("branch_rules") or {}
        if isinstance(bp, dict):
            if bp.get("protected") is True:
                bp_status = "protected"
            elif bp.get("protected") is False:
                bp_status = "unprotected"
            else:
                bp_status = bp.get("status") if bp.get("status") in ("protected", "unprotected", UNKNOWN) else UNKNOWN
        else:
            bp_status = UNKNOWN

        checks = matched.get("required_checks")
        policy_known = isinstance(checks, list)
        observed_specs: list[dict[str, Any]] | None = None
        if isinstance(checks, dict):
            policy_known = checks.get("status") == "known"
            raw_list = checks.get("checks") if isinstance(checks.get("checks"), list) else checks.get("contexts")
            if isinstance(raw_list, list):
                observed_specs = []
                for item in raw_list:
                    if isinstance(item, str) and item:
                        observed_specs.append({"context": item, "app": None})
                    elif isinstance(item, dict) and isinstance(item.get("context"), str) and item["context"]:
                        if "app_id" in item:
                            app = _positive_id(item["app_id"])
                        else:
                            app = _norm_app(item.get("app") or item.get("app_slug")) or None
                        observed_specs.append({"context": item["context"], "app": app})
        elif isinstance(checks, list):
            observed_specs = [{"context": c, "app": None} for c in checks if isinstance(c, str) and c]

        req_checks: str | list[str] = UNKNOWN
        req_specs_internal: list[dict[str, Any]] | None = None
        if observed_specs is not None:
            app_specs = [spec for spec in observed_specs if _is_int(spec["app"])]
            visible_specs = observed_specs if policy_known else app_specs
            safe_contexts = {name: _sanitize_check_name(name, missing_data)
                             for name in dict.fromkeys(spec["context"] for spec in visible_specs)}
            if app_specs:
                base_out["required_check_app_ids"] = [
                    {"context": safe_contexts[spec["context"]], "app_id": spec["app"]} for spec in app_specs
                ]
            if policy_known:
                req_checks = list(safe_contexts.values())
                req_specs_internal = observed_specs

        copilot = matched.get("copilot")
        copilot_status = UNKNOWN
        if isinstance(copilot, dict):
            rule = copilot.get("ruleset_rule")
            if isinstance(rule, dict) and rule.get("status") == "known":
                if rule.get("enabled") is True:
                    copilot_status = "enabled"
                elif rule.get("enabled") is False:
                    copilot_status = "disabled"
            elif isinstance(copilot.get("effective_state"), str):
                copilot_status = copilot["effective_state"]
    else:
        bp_status = UNKNOWN
        req_checks = UNKNOWN
        req_specs_internal = None
        copilot_status = UNKNOWN
        missing_data.append({
            "section": "policy",
            "field": "branch_rules",
            "reason": "target_branch_differs_from_inventory_default",
            "detail": f"pr_base={pr_base_ref or UNKNOWN} inventory_default={inv_default_branch or UNKNOWN}",
        })

    # Distinguish historical/concurrent inventory snapshots from post-terminal current-policy snapshots.
    inv_gen_dt = parse_ts(inventory.get("generated_at"))
    cutoff_dt = parse_ts(pr.get("merged_at")) or parse_ts(pr.get("closed_at"))
    if inv_gen_dt is None:
        policy_temporal_scope = UNKNOWN
    elif cutoff_dt is not None and inv_gen_dt > cutoff_dt:
        policy_temporal_scope = "current_policy_post_cutoff"
    else:
        policy_temporal_scope = "historical_or_concurrent"

    req_source_bound = bool(
        isinstance(req_specs_internal, list)
        and req_specs_internal
        and all(
            bool(s.get("app")) or s["context"] in (REV.GATE_CONTEXT, REV.PROVENANCE_CONTEXT)
            for s in req_specs_internal
        )
    )

    prov = matched.get("provenance")
    prov_policy = (
        {
            "enabled": prov.get("enabled"),
            "effective_mode": prov.get("effective_mode", UNKNOWN),
            "scope": prov.get("scope"),
            "status_check": prov.get("status_check", UNKNOWN),
        }
        if isinstance(prov, dict)
        else UNKNOWN
    )

    reviewers = matched.get("reviewers")
    if isinstance(reviewers, dict):
        rg = reviewers.get("review_gate") if isinstance(reviewers.get("review_gate"), dict) else {}
        prr = reviewers.get("per_repo_review") if isinstance(reviewers.get("per_repo_review"), dict) else {}
        crv = reviewers.get("central_review") if isinstance(reviewers.get("central_review"), dict) else {}
        rev_mode: Any = {
            "review_gate_mode": rg.get("effective_mode", UNKNOWN),
            "per_repo_mode": prr.get("mode", UNKNOWN),
            "central_mode": crv.get("effective_mode", UNKNOWN),
            "central_policy_eligible": crv.get("policy_eligible"),
        }
    else:
        rev_mode = UNKNOWN

    wf = matched.get("workflows") if isinstance(matched.get("workflows"), dict) else {}
    callers_raw = wf.get("reusable_callers") or []
    pins_summary = []
    if isinstance(callers_raw, list):
        for p in callers_raw:
            if isinstance(p, dict):
                pins_summary.append({
                    "caller_file": p.get("caller_file") or UNKNOWN,
                    "target_workflow": p.get("target_workflow") or UNKNOWN,
                    "uses": p.get("uses") or UNKNOWN,
                    "pin_status": p.get("pin_status") or UNKNOWN,
                })

    inv_unknowns = [
        {"field": u.get("field", UNKNOWN), "reason": u.get("reason", UNKNOWN)}
        for u in (matched.get("unknowns") or [])
        if isinstance(u, dict)
    ]

    base_out.update({
        "status": "linked" if branch_scope_match else "partial",
        "branch_scope_match": branch_scope_match,
        "inventory_branch": inv_default_branch or UNKNOWN,
        "policy_temporal_scope": policy_temporal_scope,
        "required_checks_source_bound": req_source_bound,
        "ref": {
            "inventory_schema_version": inventory.get("schema_version"),
            "generated_at": inventory.get("generated_at"),
            "repo": matched.get("repo"),
            "digest": REV.digest12(matched),
        },
        "branch_protection_status": bp_status,
        "required_checks": req_checks,
        "_required_check_specs": req_specs_internal,
        "copilot_status": copilot_status,
        "provenance_policy": prov_policy,
        "reviewer_mode": rev_mode,
        "workflow_pin_summary": wf.get("pin_summary", UNKNOWN),
        "pinned_workflows": pins_summary,
        "inventory_unknowns": inv_unknowns,
    })
    return base_out


# ---------------------------------------------------------------------------
# Verification join by reference (check runs + commit statuses)
# ---------------------------------------------------------------------------

def classify_check_run(cr: dict[str, Any], review_bot: str | None = None) -> str:
    app_slug = str((cr.get("app") or {}).get("slug") or "").lower()
    name = str(cr.get("name") or "").lower()
    bot_prefix = (review_bot or "").lower().removesuffix("[bot]")
    if app_slug in REVIEW_BOT_APP_SLUGS or (bot_prefix and app_slug == bot_prefix):
        return "review_bot"
    if any(token in name for token in REVIEW_BOT_CHECK_NAMES):
        return "review_bot"
    if any(name.startswith(prefix) for prefix in GOVERNANCE_CHECK_PREFIXES):
        return "governance"
    return "ci"


def build_verification(
    check_runs: list[dict[str, Any]],
    statuses: list[dict[str, Any]],
    pr_head_sha: str | None,
    cutoff_dt: datetime | None,
    policy: dict[str, Any],
    reconstruction: dict[str, Any],
    *,
    review_bot: str | None = None,
    check_runs_available: bool = True,
    statuses_available: bool = True,
    missing_data: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build verification section and canonical cutoff-aware effective-attempt model shared with timing."""
    refs: list[dict[str, Any]] = []
    counts = dict(total=0, passed=0, failed=0, skipped_or_neutral=0, pending=0, unknown=0)
    # Canonical effective attempts keyed by (head, raw_name) for check runs and raw_ctx for statuses.
    all_attempts_by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
    effective_check_runs_by_head: dict[tuple[str, str], tuple[tuple[datetime, datetime, int], dict[str, Any]]] = {}
    effective_statuses: dict[str, tuple[tuple[datetime, int], dict[str, Any]]] = {}
    req_specs = policy.get("_required_check_specs")
    app_bound_checks = (
        [(spec["context"], spec["app"]) for spec in req_specs if _is_int(spec.get("app"))]
        if isinstance(req_specs, list) else []
    )
    app_bound_names = {name for name, _ in app_bound_checks}
    possible_app_runs: dict[str, list[tuple[int | None, int | None, datetime | None]]] = {}

    for cr in check_runs:
        cid = cr.get("id")
        run_id = _positive_id(cid)
        returned_head = cr.get("head_sha")
        head = returned_head or pr_head_sha
        raw_name = str(cr.get("name") or UNKNOWN)
        safe_name = _sanitize_check_name(raw_name, missing_data)
        app = cr["app"] if isinstance(cr.get("app"), dict) else {}
        app_slug = str(app.get("slug") or UNKNOWN).lower()
        reported_app_id = _positive_id(app.get("id"))
        head_verified = isinstance(returned_head, str) and bool(SHA_RE.fullmatch(returned_head))
        app_id = reported_app_id if head_verified and run_id is not None else None
        status = str(cr.get("status") or UNKNOWN).lower()
        conclusion = str(cr.get("conclusion") or "").lower() or None
        started = parse_ts(cr.get("started_at"))
        completed = parse_ts(cr.get("completed_at"))
        cat = classify_check_run(cr, review_bot=review_bot)

        # Reconstruct cutoff state accurately (applies identically to merged_at and closed_at):
        # - Started after cutoff -> post-cutoff (at_merge=False, excluded from cutoff effective state).
        # - Started at/before cutoff & completed after cutoff (or still running) -> in_progress at cutoff.
        # - Completed at/before cutoff -> completed with observed status & conclusion.
        at_cutoff = None
        eff_status = status
        eff_conclusion = conclusion
        cutoff_comp = completed
        if cutoff_dt is not None:
            if started is not None and started > cutoff_dt:
                at_cutoff = False
                cutoff_comp = None
            elif started is None and completed is not None and completed > cutoff_dt:
                at_cutoff = False
                cutoff_comp = None
            elif started is None and completed is None:
                at_cutoff = False
                cutoff_comp = None
            elif completed is not None and completed <= cutoff_dt:
                at_cutoff = True
            else:
                at_cutoff = True
                eff_status = "in_progress"
                eff_conclusion = None
                cutoff_comp = None

        attempt_at = started or completed
        reversed_times = started is not None and completed is not None and completed < started
        if (raw_name in app_bound_names and (not head_verified or returned_head == pr_head_sha)
                and (cutoff_dt is None or reversed_times or started is None or started <= cutoff_dt)):
            latest_start = None if reversed_times else attempt_at
            possible_app_runs.setdefault(raw_name, []).append((run_id, reported_app_id, latest_start))

        ref_entry = {
            "source": "check_run",
            "id": cid,
            "head_sha": head,
            "name": safe_name,
            "app": app_slug,
            "category": cat,
            "status": status,
            "conclusion": conclusion,
            "started_at": fmt_ts(started),
            "completed_at": fmt_ts(completed),
            "at_merge": at_cutoff,
        }
        if app_id is not None and raw_name in app_bound_names:
            ref_entry["app_id"] = app_id
        if cutoff_dt is not None and at_cutoff is True and eff_status != status:
            ref_entry["at_merge_status"] = eff_status
            ref_entry["at_merge_conclusion"] = eff_conclusion
        refs.append(ref_entry)

        if cutoff_dt is None or at_cutoff is True:
            order_key = (
                started or cutoff_comp or EARLIEST_UTC,
                cutoff_comp or started or EARLIEST_UTC,
                run_id or 0,
            )
            attempt_obj = {
                "raw_name": raw_name,
                "safe_name": safe_name,
                "head_sha": head,
                "app": _norm_app(app_slug) or UNKNOWN,
                "app_id": app_id if attempt_at is not None else None,
                "category": cat,
                "status": eff_status,
                "conclusion": eff_conclusion,
                "started_dt": started,
                "completed_dt": cutoff_comp,
                "order_key": order_key,
                "id": cid,
            }
            if isinstance(head, str) and head:
                all_attempts_by_key.setdefault((head, raw_name), []).append(attempt_obj)
                prev = effective_check_runs_by_head.get((head, raw_name))
                if prev is None or order_key >= prev[0]:
                    effective_check_runs_by_head[(head, raw_name)] = (order_key, attempt_obj)

    # Keep both the legacy slug index and the exact numeric App identity from GitHub.
    effective_final_by_name_app: dict[tuple[str, str | int], dict[str, Any]] = {}
    for (head, raw_name), attempts in all_attempts_by_key.items():
        if head != pr_head_sha:
            continue
        for att in attempts:
            for app_key in _check_app_keys(att):
                prev_app = effective_final_by_name_app.get((raw_name, app_key))
                if prev_app is None or att["order_key"] >= prev_app["order_key"]:
                    effective_final_by_name_app[(raw_name, app_key)] = att

    # Compare every possible competitor, including exact runs. A completion with no
    # start is only an upper bound on that run's start, not a way to order the winner.
    for name, app_id in app_bound_checks:
        effective = effective_final_by_name_app.get((name, app_id))
        if effective is None:
            continue
        start, completion = effective["started_dt"], effective["completed_dt"]
        uncertain_order = any(
            other_id != effective["id"] and (publisher is None or publisher == app_id)
            and (start is None or latest_start is None or latest_start >= start)
            for other_id, publisher, latest_start in possible_app_runs.get(name, [])
        )
        if completion is None or (start is not None and completion < start) or uncertain_order:
            effective_final_by_name_app.pop((name, app_id))

    for (head, raw_name), (_k, entry) in effective_check_runs_by_head.items():
        if head != pr_head_sha:
            continue
        conclusion = entry["conclusion"]
        status = entry["status"]
        counts["total"] += 1
        if conclusion == "success":
            counts["passed"] += 1
        elif conclusion in ("failure", "timed_out", "action_required", "cancelled", "startup_failure"):
            counts["failed"] += 1
        elif conclusion in ("skipped", "neutral", "stale"):
            counts["skipped_or_neutral"] += 1
        elif status in ("queued", "in_progress", "pending", "waiting", "requested"):
            counts["pending"] += 1
        else:
            counts["unknown"] += 1

    # Reconstruct canonical PR/base-bound governance statuses from review-evidence.py rather than
    # trusting arbitrary peer-PR statuses on the same SHA.
    recon_view = (
        reconstruction.get("atMerge")
        if reconstruction.get("merged")
        else reconstruction.get("atClose") or reconstruction.get("latest")
    ) or {}
    bound_gov_statuses: dict[str, dict[str, Any]] = {}
    if isinstance(recon_view.get("gate"), dict):
        bound_gov_statuses[REV.GATE_CONTEXT] = recon_view["gate"]
    if isinstance(recon_view.get("provenance"), dict):
        bound_gov_statuses[REV.PROVENANCE_CONTEXT] = recon_view["provenance"]

    for st in statuses:
        raw_ctx = str(st.get("context") or UNKNOWN)
        safe_ctx = _sanitize_check_name(raw_ctx, missing_data)
        sid = st.get("id")
        created = parse_ts(st.get("created_at"))
        at_cutoff = bool(created is not None and created <= cutoff_dt) if cutoff_dt is not None else None
        st_entry = {
            "source": "commit_status",
            "id": sid,
            "head_sha": pr_head_sha,
            "name": safe_ctx,
            "app": (_actor_login(st.get("creator")) or UNKNOWN).lower(),
            "category": "governance" if raw_ctx in (REV.GATE_CONTEXT, REV.PROVENANCE_CONTEXT) else "ci",
            "status": "completed" if st.get("state") in ("success", "failure", "error") else str(st.get("state") or UNKNOWN),
            "conclusion": st.get("state"),
            "started_at": fmt_ts(created),
            "completed_at": fmt_ts(created),
            "at_merge": at_cutoff,
        }
        refs.append(st_entry)
        # Skip raw governance contexts here; they are populated from PR/base-bound reconstruction below.
        if raw_ctx in (REV.GATE_CONTEXT, REV.PROVENANCE_CONTEXT):
            continue
        if cutoff_dt is None or at_cutoff is True:
            order_key = (created or EARLIEST_UTC, sid if _is_int(sid) else 0)
            prev = effective_statuses.get(raw_ctx)
            if prev is None or order_key >= prev[0]:
                effective_statuses[raw_ctx] = (order_key, dict(st_entry, raw_name=raw_ctx, completed_dt=created))

    for gov_ctx, gov_view in bound_gov_statuses.items():
        g_ts = parse_ts(gov_view.get("at"))
        g_state = str(gov_view.get("state") or UNKNOWN).lower()
        if gov_ctx == REV.PROVENANCE_CONTEXT:
            # Never credit a peer PR's SHA-wide provenance status or an unfinalized witness as passing for this PR.
            if gov_view.get("witness") is None:
                continue
            if g_state == "success" and gov_view.get("witnessFinalized") is not True:
                g_state = "unfinalized"
        effective_statuses[gov_ctx] = (
            (g_ts or EARLIEST_UTC, 0),
            {
                "source": "commit_status",
                "id": None,
                "head_sha": pr_head_sha,
                "name": gov_ctx,
                "raw_name": gov_ctx,
                "app": _norm_app(REV.STATUS_PUBLISHER),
                "category": "governance",
                "status": "completed" if g_state in ("success", "failure", "error") else g_state,
                "conclusion": g_state,
                "started_at": fmt_ts(g_ts),
                "completed_at": fmt_ts(g_ts),
                "completed_dt": g_ts,
                "at_merge": True if cutoff_dt is not None else None,
            },
        )

    for _ctx, (_k, st_entry) in effective_statuses.items():
        state = str(st_entry["conclusion"] or UNKNOWN).lower()
        counts["total"] += 1
        if state == "success":
            counts["passed"] += 1
        elif state in ("failure", "error"):
            counts["failed"] += 1
        elif state == "pending":
            counts["pending"] += 1
        else:
            counts["unknown"] += 1

    policy_scope = policy.get("policy_temporal_scope", UNKNOWN)
    gov_contexts = (REV.GATE_CONTEXT, REV.PROVENANCE_CONTEXT)
    # Even an incomplete inventory may expose a binding, without proving the requirement or its interval.
    app_coverage_unverified = bool(app_bound_checks or policy.get("required_check_app_ids"))
    if app_coverage_unverified and missing_data is not None:
        missing_data.append({
            "section": "verification",
            "field": "required_checks_source",
            "reason": "required_check_app_at_cutoff_unverified",
            "detail": None,
        })
    all_specs_attested = bool(req_specs) and all(
        bool(spec.get("app")) or spec["context"] in gov_contexts
        for spec in req_specs
    ) if isinstance(req_specs, list) else False
    if isinstance(req_specs, list) and req_specs:
        if not check_runs_available and not statuses_available:
            req_coverage = UNKNOWN
        else:
            unsatisfied = False
            for spec in req_specs:
                req_name = spec["context"]
                req_app = spec.get("app")
                applicable_ok: list[bool] = []
                # Governance contexts MUST come from reconstructed PR/base-bound commit statuses,
                # never from an arbitrary same-name check run.
                if req_name not in gov_contexts:
                    if req_app:
                        att = effective_final_by_name_app.get((req_name, req_app))
                        if att is not None:
                            applicable_ok.append(str(att["conclusion"] or "").lower() in GITHUB_PASSING_CHECK_CONCLUSIONS)
                    else:
                        eff_cr = effective_check_runs_by_head.get((pr_head_sha or "", req_name))
                        if eff_cr is not None:
                            applicable_ok.append(str(eff_cr[1]["conclusion"] or "").lower() in GITHUB_PASSING_CHECK_CONCLUSIONS)
                # Match commit statuses (strictly PR/base-bound for governance contexts, normalized app).
                if req_name in effective_statuses:
                    st_eff = effective_statuses[req_name][1]
                    if _is_int(req_app):
                        # The status creator is an account, not the publishing GitHub App.
                        # A same-name status cannot be assumed to come from the expected app.
                        applicable_ok.append(False)
                    elif not req_app or _norm_app(st_eff.get("app")) == req_app:
                        applicable_ok.append(str(st_eff["conclusion"] or "").lower() == "success")
                if not applicable_ok or not all(applicable_ok):
                    unsatisfied = True
                    break
            if not all_specs_attested and missing_data is not None:
                missing_data.append({
                    "section": "verification",
                    "field": "required_checks_source",
                    "reason": "required_checks_source_unattested",
                    "detail": None,
                })
            if unsatisfied or not (check_runs_available and statuses_available):
                req_coverage = "partial"
            elif not all_specs_attested:
                req_coverage = (
                    "matched_unattested_against_current_policy"
                    if policy_scope == "current_policy_post_cutoff"
                    else "matched_unattested"
                )
            elif policy_scope == "current_policy_post_cutoff":
                req_coverage = "verified_against_current_policy"
            elif app_bound_checks:
                req_coverage = UNKNOWN if policy_scope == UNKNOWN else "verified_against_policy_snapshot"
            else:
                req_coverage = "verified"
    elif isinstance(req_specs, list) and not req_specs:
        req_coverage = "none_required"
    else:
        req_coverage = UNKNOWN

    avail = (
        "present"
        if (check_runs_available and statuses_available)
        else "partial"
        if (check_runs_available or statuses_available)
        else "unavailable"
    )

    verification_section = {
        "trust": "platform_verified",
        "status": avail,
        "final_head_summary": counts,
        "required_checks_coverage": req_coverage,
        "required_checks_source_attested": all_specs_attested,
        "policy_temporal_scope": policy_scope,
        "refs": refs,
    }
    shared_state = {
        "all_attempts_by_key": all_attempts_by_key,
        "effective_check_runs_by_head": effective_check_runs_by_head,
        "effective_final_by_name_app": effective_final_by_name_app,
        "effective_statuses": effective_statuses,
        "req_specs": req_specs,
        "app_coverage_unverified": app_coverage_unverified,
    }
    return verification_section, shared_state


# ---------------------------------------------------------------------------
# Revisions join by reference
# ---------------------------------------------------------------------------

def build_revisions(
    pr_head_sha: str | None,
    commits: list[dict[str, Any]],
    events: list[dict[str, Any]],
    review_entries: list[dict[str, Any]],
    verification_refs: list[dict[str, Any]],
    claimed_revisions: list[dict[str, Any]],
    verified_merge_base_sha: str | None,
) -> list[dict[str, Any]]:
    by_sha: dict[str, dict[str, Any]] = {}

    def ensure(sha: str) -> dict[str, Any]:
        if sha not in by_sha:
            by_sha[sha] = {
                "head_sha": sha,
                "is_final": sha == pr_head_sha,
                "observed_at": None,
                "observed_source": UNKNOWN,
                "push_count": 0,
                "change_kind": UNKNOWN,
                "merge_base_sha": None,
                "claimed_merge_base_sha": None,
                "claimed_recorded_at": None,
                "provenance_claimed": False,
                "review_refs": [],
                "verification_refs": [],
            }
        return by_sha[sha]

    def record_obs(sha: str, ts: datetime | None, source: str) -> None:
        rec = ensure(sha)
        if ts is None:
            return
        cur = parse_ts(rec["observed_at"])
        if cur is None or ts < cur:
            rec["observed_at"] = fmt_ts(ts)
            rec["observed_source"] = source

    for cm in commits:
        sha = cm.get("sha")
        if not isinstance(sha, str) or not sha:
            continue
        commit_obj = cm.get("commit") or {}
        ts = parse_ts((commit_obj.get("committer") or {}).get("date")) or parse_ts((commit_obj.get("author") or {}).get("date"))
        record_obs(sha, ts, "commit")
        ensure(sha)["push_count"] = max(ensure(sha)["push_count"], 1)

    for ev in events:
        etype = ev.get("event")
        if etype == "committed":
            sha = ev.get("sha") or ev.get("commit_id")
            if isinstance(sha, str) and sha:
                record_obs(sha, parse_ts(_event_timestamp(ev)), "timeline_commit")
                ensure(sha)["push_count"] = max(ensure(sha)["push_count"], 1)
        elif etype == "head_ref_force_pushed":
            sha = ev.get("commit_id") or ev.get("after")
            if isinstance(sha, str) and sha:
                record_obs(sha, parse_ts(_event_timestamp(ev)), "force_push")
                ensure(sha)["push_count"] += 1

    for crev in claimed_revisions:
        sha = crev["head_sha"]
        rec = ensure(sha)
        rec["provenance_claimed"] = True
        if crev.get("change_kind") and crev["change_kind"] != UNKNOWN:
            rec["change_kind"] = crev["change_kind"]
        # Keep author-claimed merge_base_sha and recorded_at separate from platform-verified fields.
        if crev.get("merge_base_sha") and not rec["claimed_merge_base_sha"]:
            rec["claimed_merge_base_sha"] = crev["merge_base_sha"]
        if crev.get("recorded_at") and not rec["claimed_recorded_at"]:
            rec["claimed_recorded_at"] = crev["recorded_at"]

    for r in review_entries:
        sha = r.get("head")
        if not isinstance(sha, str) or not sha:
            continue
        rec = ensure(sha)
        record_obs(sha, parse_ts(r.get("submitted")), "review")
        rec["review_refs"].append({
            "source": r["source"],
            "id": r["id"],
            "actor": r["actor"],
            "state": r["state"],
            "current": r.get("current"),
        })

    for v in verification_refs:
        sha = v.get("head_sha")
        if not isinstance(sha, str) or not sha:
            continue
        rec = ensure(sha)
        rec["verification_refs"].append({
            "source": v["source"],
            "id": v["id"],
            "name": v["name"],
            "category": v["category"],
            "conclusion": v["conclusion"],
        })

    if isinstance(pr_head_sha, str) and pr_head_sha:
        final_rec = ensure(pr_head_sha)
        final_rec["is_final"] = True
        if verified_merge_base_sha:
            final_rec["merge_base_sha"] = verified_merge_base_sha

    ordered = sorted(
        by_sha.values(),
        key=lambda r: (
            1 if r["is_final"] else 0,
            str(r["observed_at"] or "9999-99-99T99:99:99Z"),
            r["head_sha"],
        ),
    )
    for idx, rec in enumerate(ordered, start=1):
        rec["index"] = idx
    return ordered


# ---------------------------------------------------------------------------
# Follow-up references (4.4 deferred explicitly)
# ---------------------------------------------------------------------------

def build_follow_up(
    repo: str,
    pr_body: str | None,
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    linked_seen: dict[tuple[str, int, str], dict[str, Any]] = {}
    clean_body = REV._strip_fences(pr_body or "")
    for m in ISSUE_REF_RE.finditer(clean_body):
        rel = re.sub(r"\s+", "_", m.group("rel").lower())
        if rel in ("fix", "fixes", "fixed"):
            rel = "fixes"
        elif rel in ("close", "closes", "closed"):
            rel = "closes"
        elif rel in ("resolve", "resolves", "resolved"):
            rel = "resolves"
        elif rel in ("ref", "refs"):
            rel = "refs"
        target_repo = m.group("url_repo") or m.group("slug") or repo
        raw_digits = m.group("url_num") or m.group("num") or ""
        if not raw_digits.isdigit() or len(raw_digits) > 10:
            continue
        num = int(raw_digits)
        if num < 1 or num > MAX_ISSUE_NUMBER:
            continue
        key = (target_repo.lower(), num, rel)
        if key not in linked_seen:
            linked_seen[key] = {
                "repo": target_repo,
                "number": num,
                "relation": rel,
                "source": "pr_body",
            }

    xref_seen: dict[tuple[str, int, str], dict[str, Any]] = {}
    for ev in events:
        if ev.get("event") != "cross-referenced":
            continue
        issue = (ev.get("source") or {}).get("issue") or {}
        num = issue.get("number")
        if not _is_int(num):
            continue
        src_repo = (issue.get("repository") or {}).get("full_name")
        if not src_repo:
            rurl = str(issue.get("repository_url") or "")
            rm = re.search(r"/repos/([A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+)$", rurl)
            src_repo = rm.group(1) if rm else repo
        kind = "pull_request" if issue.get("pull_request") else "issue"
        key = (src_repo.lower(), num, kind)
        if key not in xref_seen:
            xref_seen[key] = {
                "repo": src_repo,
                "number": num,
                "kind": kind,
                "created_at": fmt_ts(parse_ts(_event_timestamp(ev))),
                "actor_type": ((ev.get("actor") or {}).get("type") or UNKNOWN),
            }

    return {
        "status": "deferred_4_4",
        "deferred_item": "4.4",
        "linked_issues": sorted(linked_seen.values(), key=lambda x: (x["repo"].lower(), x["number"], x["relation"])),
        "cross_references": sorted(xref_seen.values(), key=lambda x: (x["repo"].lower(), x["number"], x["kind"])),
        "observation_windows": {
            "d7": {"status": "not_evaluated", "reason": "deferred_4_4"},
            "d30": {"status": "not_evaluated", "reason": "deferred_4_4"},
            "d90": {"status": "not_evaluated", "reason": "deferred_4_4"},
        },
    }


# ---------------------------------------------------------------------------
# Item 4.2: Timing decomposition, owner interruptions, per-review overhead
# ---------------------------------------------------------------------------

def _is_owner_actor(
    actor: dict[str, Any] | None,
    author_association: str | None,
    owner_logins: set[str],
) -> tuple[bool, str]:
    if _is_bot_actor(actor):
        return False, "bot"
    login = (_actor_login(actor) or "").lower()
    if login and login in owner_logins:
        return True, "owner"
    assoc = str(author_association or "").upper()
    if assoc in OWNER_ASSOCIATIONS:
        return True, assoc.lower()
    return False, "external_human" if login else UNKNOWN


def _parse_agent_spans(
    agent_spans: list[dict[str, Any]] | None,
    window_start: datetime,
    window_end: datetime,
    anomalies: list[dict[str, Any]],
) -> tuple[str, str | None, list[tuple[datetime, datetime]], list[tuple[datetime, datetime]]]:
    """Return (status, reason, in_pr_intervals, pre_pr_intervals).

    Distinguishes absent telemetry (`None`), valid empty telemetry (`[]`), partially valid
    telemetry, and entirely rejected telemetry (all entries invalid -> `unknown`, never `0`).
    """
    if agent_spans is None:
        return UNKNOWN, "no_agent_session_telemetry", [], []
    if not isinstance(agent_spans, list):
        anomalies.append({"kind": "invalid_agent_span", "index": 0, "reason": "expected_array"})
        return UNKNOWN, "invalid_agent_spans_format", [], []
    if not agent_spans:
        return "measured", None, [], []

    in_pr: list[tuple[datetime, datetime]] = []
    pre_pr: list[tuple[datetime, datetime]] = []
    valid_count = 0
    invalid_count = 0
    for idx, span in enumerate(agent_spans):
        if not isinstance(span, dict):
            invalid_count += 1
            anomalies.append({"kind": "invalid_agent_span", "index": idx, "reason": "not_an_object"})
            continue
        s = parse_ts(span.get("start"))
        e = parse_ts(span.get("end"))
        if s is None or e is None:
            invalid_count += 1
            anomalies.append({"kind": "invalid_agent_span", "index": idx, "reason": "unparseable_timestamp"})
            continue
        if e <= s:
            invalid_count += 1
            anomalies.append({
                "kind": "invalid_agent_span",
                "index": idx,
                "reason": "non_positive_duration",
                "delta_seconds": _us_to_seconds(_delta_us(s, e)),
            })
            continue
        valid_count += 1
        if s < window_start:
            pre_end = e if e < window_start else window_start
            if pre_end > s:
                pre_pr.append((s, pre_end))
        if e > window_start and s < window_end:
            cs = s if s > window_start else window_start
            ce = e if e < window_end else window_end
            if ce > cs:
                in_pr.append((cs, ce))

    if valid_count == 0:
        return UNKNOWN, "all_agent_spans_invalid", [], []
    if invalid_count > 0:
        return "partial", "some_agent_spans_invalid", merge_intervals(in_pr), merge_intervals(pre_pr)
    return "measured", None, merge_intervals(in_pr), merge_intervals(pre_pr)


def _extract_draft_intervals(
    pr: dict[str, Any],
    events: list[dict[str, Any]],
    window_start: datetime,
    window_end: datetime,
) -> list[tuple[datetime, datetime]]:
    transitions: list[tuple[datetime, str]] = []
    for ev in events:
        etype = ev.get("event")
        if etype in ("ready_for_review", "convert_to_draft", "converted_to_draft"):
            ts = parse_ts(_event_timestamp(ev))
            if ts is not None and window_start <= ts <= window_end:
                transitions.append((ts, etype))
    transitions.sort(key=lambda x: x[0])

    # Determine initial draft state at window_start.
    if transitions:
        is_draft = transitions[0][1] == "ready_for_review"
    else:
        is_draft = bool(pr.get("draft"))

    intervals: list[tuple[datetime, datetime]] = []
    draft_start: datetime | None = window_start if is_draft else None
    for ts, etype in transitions:
        if etype == "ready_for_review":
            if draft_start is not None and ts > draft_start:
                intervals.append((draft_start, ts))
            draft_start = None
        else:
            if draft_start is None:
                draft_start = ts
    if draft_start is not None and window_end > draft_start:
        intervals.append((draft_start, window_end))
    return merge_intervals(intervals)


def _is_hold_resolver(
    actor: dict[str, Any] | None,
    author_association: str | None,
    owner_logins: set[str],
    *,
    allow_intake_bot: bool,
) -> tuple[bool, bool]:
    """Return (authorized, permission_uncertain) matching pr-intake.yml controlled-hold rules.

    - Only `github-actions[bot]` is exempt when `allow_intake_bot=True` (for trade-off label removals).
    - Repo owners (`owner_logins` or `author_association == "OWNER"`) are authorized.
    - Non-owner `MEMBER`/`COLLABORATOR` actors lack attested admin permission offline -> `(False, True)`.
    - All other bots and external users are unauthorized -> `(False, False)`.
    """
    login = (_actor_login(actor) or "").lower()
    if allow_intake_bot and login == "github-actions[bot]":
        return True, False
    if _is_bot_actor(actor):
        return False, False
    if login and login in owner_logins:
        return True, False
    assoc = str(author_association or "").upper()
    if assoc == "OWNER":
        return True, False
    if assoc in ("NONE", "FIRST_TIME_CONTRIBUTOR", "FIRST_TIMER", "CONTRIBUTOR"):
        return False, False
    # Missing author_association (typical of GitHub /issues/{n}/events) or MEMBER/COLLABORATOR
    # cannot establish repo admin permission offline -> preserve uncertainty without closing hold.
    return False, True


def _extract_owner_wait_and_interruptions(
    events: list[dict[str, Any]],
    comments: list[dict[str, Any]],
    reviews: list[dict[str, Any]],
    window_start: datetime,
    window_end: datetime,
    owner_logins: set[str],
    *,
    timeline_available: bool,
    issue_events_available: bool,
    comments_available: bool,
    reviews_available: bool,
) -> tuple[list[tuple[datetime, datetime]], dict[str, Any], bool]:
    wait_intervals: list[tuple[datetime, datetime]] = []
    hold_open_since: dict[str, datetime] = {}
    human_review_req_since: dict[str, datetime] = {}
    hold_perm_uncertain = False

    interruption_events: dict[tuple[Any, ...], dict[str, Any]] = {}

    def add_interruption(category: str, kind: str, at: datetime, source: str, item_id: Any, role: str) -> None:
        key = (category, kind, source, item_id if _is_int(item_id) else fmt_ts(at))
        if key not in interruption_events:
            interruption_events[key] = {
                "category": category,
                "kind": kind,
                "at": fmt_ts(at),
                "source": source,
                "id": item_id,
                "actor_role": role,
            }

    # Pre-index owner comments and owner reviews for interruptions and chronological owner-request closing.
    owner_responses: list[tuple[datetime, str]] = []
    for c in comments:
        ts = parse_ts(c.get("created_at"))
        if ts is None or ts < window_start or ts > window_end:
            continue
        actor = c.get("user")
        is_owner, role = _is_owner_actor(actor, c.get("author_association"), owner_logins)
        if not is_owner:
            continue
        login = (_actor_login(actor) or "").lower()
        if login:
            owner_responses.append((ts, login))
        body = str(c.get("body") or "")
        if MANUAL_REVIEW_CMD_RE.search(body):
            add_interruption("manual_review_commands", "comment_command", ts, "comment", c.get("id"), role)
        else:
            add_interruption("human_comments", "comment", ts, "comment", c.get("id"), role)

    for r in reviews:
        if str(r.get("state") or "").upper() == "PENDING":
            continue
        ts = parse_ts(r.get("submitted_at"))
        if ts is None or ts < window_start or ts > window_end:
            continue
        actor = r.get("user")
        is_owner, role = _is_owner_actor(actor, r.get("author_association"), owner_logins)
        if not is_owner:
            continue
        login = (_actor_login(actor) or "").lower()
        if login:
            owner_responses.append((ts, login))
        add_interruption("human_review_submissions", str(r.get("state") or "reviewed").lower(), ts, "review", r.get("id"), role)

    # Track owner-scoped human review requests chronologically alongside owner responses so multi-round requests close cleanly.
    owner_req_stream: list[tuple[datetime, int, str, str]] = []
    for resp_ts, resp_login in owner_responses:
        owner_req_stream.append((resp_ts, 0, "response", resp_login))

    for ev in events:
        ts = parse_ts(_event_timestamp(ev))
        if ts is None or ts < window_start or ts > window_end:
            continue
        etype = ev.get("event")
        actor = ev.get("actor") or ev.get("user")
        is_owner, role = _is_owner_actor(actor, ev.get("author_association"), owner_logins)

        if etype == "labeled":
            lname = (ev.get("label") or {}).get("name") or ""
            if lname in OWNER_HOLD_LABELS:
                hold_open_since.setdefault(lname, ts)
                if is_owner:
                    add_interruption("tradeoff_or_hold_resolutions", f"labeled:{lname}", ts, "event", ev.get("id"), role)
            elif lname in OWNER_HOLD_CLEAR_LABELS:
                # Match pr-intake.yml: only verified owner/admin authorizes human:tradeoff-approved.
                authorized, uncertain = _is_hold_resolver(
                    actor, ev.get("author_association"), owner_logins, allow_intake_bot=False
                )
                if authorized:
                    if "human:tradeoff-review" in hold_open_since:
                        wait_intervals.append((hold_open_since.pop("human:tradeoff-review"), ts))
                elif uncertain and "human:tradeoff-review" in hold_open_since:
                    hold_perm_uncertain = True
                if is_owner:
                    add_interruption("tradeoff_or_hold_resolutions", f"labeled:{lname}", ts, "event", ev.get("id"), role)
            elif is_owner and (lname.startswith("review:") or lname.startswith("reviewer:")):
                add_interruption("manual_label_edits", f"labeled:{lname}", ts, "event", ev.get("id"), role)

        elif etype == "unlabeled":
            lname = (ev.get("label") or {}).get("name") or ""
            if lname in hold_open_since:
                # Match pr-intake.yml: only verified owner/admin or github-actions[bot] can clear a controlled hold.
                authorized, uncertain = _is_hold_resolver(
                    actor,
                    ev.get("author_association"),
                    owner_logins,
                    allow_intake_bot=(lname in OWNER_HOLD_LABELS),
                )
                if authorized:
                    wait_intervals.append((hold_open_since.pop(lname), ts))
                elif uncertain:
                    hold_perm_uncertain = True
                if is_owner:
                    add_interruption("tradeoff_or_hold_resolutions", f"unlabeled:{lname}", ts, "event", ev.get("id"), role)
            elif is_owner and (lname.startswith("review:") or lname.startswith("reviewer:")):
                add_interruption("manual_label_edits", f"unlabeled:{lname}", ts, "event", ev.get("id"), role)

        elif etype == "review_requested":
            req = ev.get("requested_reviewer")
            if isinstance(req, dict) and not _is_bot_actor(req):
                req_is_owner, _ = _is_owner_actor(req, None, owner_logins)
                req_login = (_actor_login(req) or "").lower()
                if req_is_owner and req_login:
                    owner_req_stream.append((ts, 1, "requested", req_login))
                if is_owner:
                    add_interruption("manual_review_commands", "human_review_requested", ts, "event", ev.get("id"), role)

        elif etype == "review_request_removed":
            req = ev.get("requested_reviewer")
            if isinstance(req, dict) and not _is_bot_actor(req):
                req_is_owner, _ = _is_owner_actor(req, None, owner_logins)
                req_login = (_actor_login(req) or "").lower()
                if req_is_owner and req_login:
                    owner_req_stream.append((ts, 0, "removed", req_login))
                if is_owner:
                    add_interruption("manual_review_commands", "human_review_request_removed", ts, "event", ev.get("id"), role)

        elif etype == "merged" and is_owner:
            add_interruption("manual_merges", "merged", ts, "event", ev.get("id"), role)

    # Close any open hold intervals at window_end.
    for start_ts in hold_open_since.values():
        if window_end > start_ts:
            wait_intervals.append((start_ts, window_end))

    # Replay owner human review requests/responses chronologically across multiple rounds.
    owner_req_stream.sort(key=lambda item: (item[0], item[1]))
    for ts, _prio, kind, req_login in owner_req_stream:
        if kind == "requested":
            human_review_req_since.setdefault(req_login, ts)
        elif req_login in human_review_req_since:
            start_ts = human_review_req_since.pop(req_login)
            if ts > start_ts:
                wait_intervals.append((start_ts, ts))

    for start_ts in human_review_req_since.values():
        if window_end > start_ts:
            wait_intervals.append((start_ts, window_end))

    merged_wait = clip_intervals(wait_intervals, window_start, window_end)
    ordered_events = sorted(interruption_events.values(), key=lambda e: (e["at"] or "", e["category"], str(e["id"])))

    by_category = {
        "tradeoff_or_hold_resolutions": 0,
        "manual_review_commands": 0,
        "human_review_submissions": 0,
        "human_comments": 0,
        "manual_label_edits": 0,
        "manual_merges": 0,
    }
    for item in ordered_events:
        cat = item["category"]
        by_category[cat] = by_category.get(cat, 0) + 1

    mid_flight = sum(v for k, v in by_category.items() if k != "manual_merges")
    all_owner_sources = (
        timeline_available
        and issue_events_available
        and comments_available
        and reviews_available
        and not hold_perm_uncertain
    )
    any_owner_source = timeline_available or issue_events_available or comments_available or reviews_available
    if all_owner_sources:
        oi_status = "measured"
    elif any_owner_source:
        oi_status = "partial"
    else:
        oi_status = UNKNOWN
    summary = {
        "status": oi_status,
        "owner_logins_configured": sorted(owner_logins),
        "mid_flight_count": mid_flight if any_owner_source else None,
        "total_owner_actions": sum(by_category.values()) if any_owner_source else None,
        "by_category": by_category if any_owner_source else {},
        "owner_wait_seconds": _us_to_seconds(sum_intervals_us(merged_wait)) if any_owner_source else None,
        "events": ordered_events,
    }
    return merged_wait, summary, hold_perm_uncertain


def _extract_ci_intervals(
    check_runs: list[dict[str, Any]],
    window_start: datetime,
    window_end: datetime,
    anomalies: list[dict[str, Any]],
    *,
    review_bot: str | None = None,
) -> tuple[
    list[tuple[datetime, datetime]],
    dict[str, list[tuple[datetime, datetime]]],
    list[tuple[str, str, datetime]],
    dict[tuple[str, str], list[datetime]],
]:
    """Return (merged_ci_intervals, ci_intervals_by_head, failed_ci_runs, passed_ci_by_key)."""
    all_ci: list[tuple[datetime, datetime]] = []
    by_head: dict[str, list[tuple[datetime, datetime]]] = {}
    failed_runs: list[tuple[str, str, datetime]] = []
    passed_by_key: dict[tuple[str, str], list[datetime]] = {}

    for cr in check_runs:
        cat = classify_check_run(cr, review_bot=review_bot)
        if cat not in ("ci", "governance"):
            continue
        conclusion = str(cr.get("conclusion") or "").lower()
        if conclusion in ("skipped", "neutral"):
            continue
        started = parse_ts(cr.get("started_at"))
        completed = parse_ts(cr.get("completed_at"))
        if started is None:
            continue
        if completed is not None and completed < started:
            anomalies.append({
                "kind": "clock_skew",
                "source": "check_run",
                "id": cr.get("id"),
                "name": _sanitize_check_name(cr.get("name")),
                "delta_seconds": _us_to_seconds(_delta_us(started, completed)),
            })
            continue
        end = completed if completed is not None else window_end
        if started >= window_end or end <= window_start:
            continue
        cs = started if started > window_start else window_start
        ce = end if end < window_end else window_end
        head = str(cr.get("head_sha") or "")
        name = str(cr.get("name") or "")
        if ce > cs:
            all_ci.append((cs, ce))
            if head:
                by_head.setdefault(head, []).append((cs, ce))
        if cat == "ci" and completed is not None and window_start <= completed <= window_end:
            if conclusion in ("failure", "timed_out"):
                failed_runs.append((name, head, completed))
            elif conclusion == "success":
                passed_by_key.setdefault((name, head), []).append(completed)

    merged_all = merge_intervals(all_ci)
    merged_by_head = {h: merge_intervals(iv) for h, iv in by_head.items()}
    for k in passed_by_key:
        passed_by_key[k].sort()
    failed_runs.sort(key=lambda x: x[2])
    return merged_all, merged_by_head, failed_runs, passed_by_key


def _revision_boundaries(
    revisions: list[dict[str, Any]],
    events: list[dict[str, Any]],
    check_runs: list[dict[str, Any]],
    window_start: datetime,
    window_end: datetime,
) -> list[tuple[datetime, str, str]]:
    """Sorted list of (timestamp, head_sha_or_empty, source) representing observed head/push boundaries.

    Prefers platform-observed push transitions (`force_push`, earliest check-run start on a new head,
    `ready_for_review`), and retains chronological commit timestamps only when consistent with push order.
    """
    bounds: list[tuple[datetime, str, str]] = []
    seen: set[tuple[datetime, str]] = set()
    observed_push_shas: set[str] = set()

    def add(ts: datetime | None, sha: str, src: str) -> None:
        if ts is None or ts > window_end:
            return
        k = (ts, sha)
        if k not in seen:
            seen.add(k)
            bounds.append((ts, sha, src))

    # 1. Explicit platform-observed force-push / ready transitions.
    for ev in events:
        etype = ev.get("event")
        if etype in ("head_ref_force_pushed", "ready_for_review"):
            ts = parse_ts(_event_timestamp(ev))
            sha = str(ev.get("sha") or ev.get("commit_id") or ev.get("after") or "")
            if ts is not None and window_start <= ts <= window_end:
                add(ts, sha, "force_push" if etype == "head_ref_force_pushed" else etype)
                if sha and etype == "head_ref_force_pushed":
                    observed_push_shas.add(sha)

    # 2. Earliest check-run start per head SHA inside the PR window attests a server-observed push
    #    for subsequent revisions (skip the initial head whose check run starts at PR creation).
    earliest_check_by_head: dict[str, datetime] = {}
    for cr in check_runs:
        sha = cr.get("head_sha")
        st = parse_ts(cr.get("started_at"))
        if isinstance(sha, str) and sha and st is not None and window_start <= st <= window_end:
            prev = earliest_check_by_head.get(sha)
            if prev is None or st < prev:
                earliest_check_by_head[sha] = st
    initial_head_shas = {
        r["head_sha"]
        for r in revisions
        if isinstance(r.get("head_sha"), str)
        and r.get("observed_source") in ("commit", "timeline_commit")
        and parse_ts(r.get("observed_at")) is not None
        and parse_ts(r.get("observed_at")) <= window_start
        and (earliest_check_by_head.get(r["head_sha"]) is None or earliest_check_by_head[r["head_sha"]] == window_start)
    }
    if not initial_head_shas and revisions and isinstance(revisions[0].get("head_sha"), str):
        first_sha = revisions[0]["head_sha"]
        if earliest_check_by_head.get(first_sha) == window_start:
            initial_head_shas.add(first_sha)
    platform_observed_shas: set[str] = set(observed_push_shas)
    for sha, st in earliest_check_by_head.items():
        if sha in initial_head_shas:
            continue
        if sha not in observed_push_shas and st > window_start:
            add(st, sha, "check_run_started")
            platform_observed_shas.add(sha)

    # 3. Embedded Git commit timestamps are used ONLY for revisions without a platform-observed push transition.
    for rev in revisions:
        if rev.get("observed_source") not in ("commit", "timeline_commit", "force_push"):
            continue
        sha = rev["head_sha"]
        if rev.get("observed_source") != "force_push" and sha in platform_observed_shas:
            continue
        ts = parse_ts(rev.get("observed_at"))
        if ts is not None:
            add(ts, sha, rev["observed_source"])

    for ev in events:
        if ev.get("event") == "committed":
            ts = parse_ts(_event_timestamp(ev))
            sha = str(ev.get("sha") or ev.get("commit_id") or "")
            if ts is not None and ts >= window_start and sha not in platform_observed_shas:
                add(ts, sha, "committed")

    bounds.sort(key=lambda x: (x[0], x[1]))
    return bounds


def _analyze_reviews_and_corrections(
    pr: dict[str, Any],
    evidence: dict[str, Any],
    reconstruction: dict[str, Any],
    events: list[dict[str, Any]],
    comments: list[dict[str, Any]],
    check_runs: list[dict[str, Any]],
    revisions: list[dict[str, Any]],
    ci_by_head: dict[str, list[tuple[datetime, datetime]]],
    verif_state: dict[str, Any],
    draft_intervals: list[tuple[datetime, datetime]],
    window_start: datetime,
    window_end: datetime,
    *,
    review_bot: str | None = None,
    reviews_available: bool = True,
    comments_available: bool = True,
    check_runs_available: bool = True,
    checked_revisions: set[str] | None = None,
    expected_revisions_count: int = 0,
) -> tuple[list[tuple[datetime, datetime]], list[tuple[datetime, datetime]], dict[str, Any]]:
    bounds = _revision_boundaries(revisions, events, check_runs, window_start, window_end)
    pr_head_sha = str((pr.get("head") or {}).get("sha") or "")
    terminal_view = (
        reconstruction.get("atMerge")
        if reconstruction.get("merged")
        else reconstruction.get("atClose") or reconstruction.get("latest")
    ) or {}
    terminal_final_current: dict[tuple[Any, Any], Any] = {
        (r.get("source"), r.get("id")): r.get("current")
        for r in (terminal_view.get("finalRevision") or [])
    }
    rev_index_by_sha = {
        r["head_sha"]: r.get("index", idx)
        for idx, r in enumerate(revisions, start=1)
        if isinstance(r.get("head_sha"), str) and r["head_sha"]
    }
    comment_ts_by_id = {
        c.get("id"): parse_ts(c.get("created_at"))
        for c in comments
        if _is_int(c.get("id"))
    }
    cmd_comment_times = sorted(
        ts
        for c in comments
        if MANUAL_REVIEW_CMD_RE.search(str(c.get("body") or ""))
        for ts in [parse_ts(c.get("created_at"))]
        if ts is not None and window_start <= ts <= window_end
    )
    copilot_started = sorted(
        ts
        for ev in events
        if ev.get("event") == "copilot_work_started"
        for ts in [parse_ts(_event_timestamp(ev))]
        if ts is not None and window_start <= ts <= window_end
    )
    bot_review_requests: list[tuple[datetime, str]] = []
    for ev in events:
        if ev.get("event") == "review_requested":
            ts = parse_ts(_event_timestamp(ev))
            req = ev.get("requested_reviewer")
            if ts is not None and window_start <= ts <= window_end and isinstance(req, dict) and _is_bot_actor(req):
                bot_review_requests.append((ts, (_actor_login(req) or "").lower()))
    bot_review_requests.sort(key=lambda x: x[0])

    review_bot_checks: list[tuple[str, str, datetime, datetime | None]] = []
    for cr in check_runs:
        if classify_check_run(cr, review_bot=review_bot) != "review_bot":
            continue
        if str(cr.get("conclusion") or "").lower() == "skipped":
            continue
        s = parse_ts(cr.get("started_at"))
        e = parse_ts(cr.get("completed_at"))
        if s is not None and (e is None or e >= s):
            review_bot_checks.append((
                str((cr.get("app") or {}).get("slug") or "").lower(),
                str(cr.get("head_sha") or ""),
                s,
                e,
            ))

    # Build combined review list (counting reviews + failures within window).
    combined_items: list[dict[str, Any]] = []
    for row in evidence.get("evidence") or []:
        ts = parse_ts(row.get("submitted"))
        if ts is not None and window_start <= ts <= window_end:
            combined_items.append({"kind": "review", "row": row, "submitted_dt": ts})
    for fail in evidence.get("failures") or []:
        ts = parse_ts(fail.get("submitted"))
        if ts is not None and window_start <= ts <= window_end:
            combined_items.append({"kind": "failure", "row": fail, "submitted_dt": ts})
    combined_items.sort(key=lambda x: (x["submitted_dt"], str(x["row"].get("id"))))

    ready_times = sorted(
        ts
        for ev in events
        if ev.get("event") == "ready_for_review"
        for ts in [parse_ts(_event_timestamp(ev))]
        if ts is not None and window_start <= ts <= window_end
    )
    opened_as_draft = bool(draft_intervals and draft_intervals[0][0] == window_start)

    review_wait_intervals: list[tuple[datetime, datetime]] = []
    correction_intervals: list[tuple[datetime, datetime]] = []
    per_review_rows: list[dict[str, Any]] = []

    # Track last review submission (and its head) per actor so same-HEAD repeats never reuse stale triggers.
    last_submitted_by_actor: dict[str, tuple[datetime, str]] = {}

    for item in combined_items:
        row = item["row"]
        is_failure = item["kind"] == "failure"
        submitted: datetime = item["submitted_dt"]
        actor = str(row.get("actor") or UNKNOWN)
        head = str(row.get("head") or "")
        state = str(row.get("kind") if is_failure else (row.get("state") or UNKNOWN)).lower()
        # Advisory reviews never open blocking correction windows.
        is_blocking = (not is_failure) and (not bool(row.get("advisory"))) and (state in REV.BLOCKING_STATES)

        prev_entry = last_submitted_by_actor.get(actor)
        prev_actor_ts = prev_entry[0] if prev_entry else None
        same_head_repeat = bool(prev_entry and prev_entry[1] == head and head)
        floor_ts = max(window_start, prev_actor_ts) if prev_actor_ts else window_start

        # Find latest revision boundary <= submitted (matching head if available), bounded by floor_ts for same-HEAD repeats.
        if same_head_repeat:
            rev_bound = None
        else:
            head_bounds = [b for b in bounds if b[1] == head and b[0] <= submitted]
            any_bounds = [b for b in bounds if floor_ts <= b[0] <= submitted]
            rev_bound = head_bounds[-1] if head_bounds else (any_bounds[-1] if any_bounds else None)
            if rev_bound is not None and rev_bound[0] < window_start:
                rev_bound = (ready_times[0], head, "ready_for_review") if ready_times and ready_times[0] <= submitted else (
                    (window_start, head, "pr_created") if not opened_as_draft else None
                )
            elif rev_bound is not None:
                for ds, de in draft_intervals:
                    if ds <= rev_bound[0] < de <= submitted:
                        rev_bound = (de, head, "ready_for_review")
                        break
            if rev_bound is not None and prev_actor_ts is not None and rev_bound[0] < prev_actor_ts:
                rev_bound = None

        search_floor = max(rev_bound[0], floor_ts) if rev_bound is not None else floor_ts

        trigger_at: datetime | None = None
        trigger_source = UNKNOWN
        started_at: datetime | None = None

        # 1. Explicit handledCommentId on custom review (must post-date previous submission on same-HEAD repeat).
        hcid = row.get("handledCommentId")
        if _is_int(hcid) and comment_ts_by_id.get(hcid) is not None:
            hc_ts = comment_ts_by_id[hcid]
            if hc_ts <= submitted and (not same_head_repeat or (prev_actor_ts is not None and hc_ts > prev_actor_ts)):
                trigger_at = hc_ts
                trigger_source = "handled_comment"

        # 2. Native Copilot signals (review_requested / copilot_work_started), strictly after prior submission on same-HEAD repeat.
        if actor == "copilot-pull-request-reviewer[bot]":
            c_reqs = [
                t for t, login in bot_review_requests
                if "copilot" in login
                and (t > prev_actor_ts if same_head_repeat and prev_actor_ts is not None else t >= search_floor)
                and t <= submitted
            ]
            c_starts = [
                t for t in copilot_started
                if (t > prev_actor_ts if same_head_repeat and prev_actor_ts is not None else t >= search_floor)
                and t <= submitted
            ]
            if c_starts:
                started_at = c_starts[-1]
            if trigger_at is None:
                if c_reqs:
                    trigger_at = c_reqs[-1]
                    trigger_source = "review_requested"
                elif started_at is not None:
                    trigger_at = started_at
                    trigger_source = "copilot_work_started"

        # 3. Third-party review bot check run start time.
        if started_at is None and actor != "custom":
            actor_slug = actor.lower().removesuffix("[bot]")
            matching_checks = [
                s for slug, ch_head, s, _e in review_bot_checks
                if (slug == actor_slug or actor_slug in slug)
                and (not head or not ch_head or ch_head == head)
                and (s > prev_actor_ts if same_head_repeat and prev_actor_ts is not None else s >= search_floor)
                and s <= submitted
            ]
            if matching_checks:
                started_at = matching_checks[-1]

        # 4. Command comment or revision boundary fallback (never reuse old revision/PR-open triggers on same-HEAD repeats).
        if trigger_at is None:
            cmds = [
                t for t in cmd_comment_times
                if (t > prev_actor_ts if same_head_repeat and prev_actor_ts is not None else t >= search_floor)
                and t <= submitted
            ]
            if cmds and actor == "custom":
                trigger_at = cmds[-1]
                trigger_source = "command_comment"
            elif not same_head_repeat:
                if rev_bound is not None and rev_bound[0] <= submitted:
                    trigger_at = rev_bound[0]
                    trigger_source = rev_bound[2]
                elif ready_times and ready_times[0] <= submitted and (prev_actor_ts is None or ready_times[0] >= prev_actor_ts):
                    trigger_at = ready_times[0]
                    trigger_source = "ready_for_review"
                elif not opened_as_draft and prev_actor_ts is None:
                    trigger_at = window_start
                    trigger_source = "pr_created"

        if trigger_at is not None and trigger_at < window_start:
            trigger_at = window_start

        unknown_fields: list[str] = []
        review_wait_us: int | None = None
        queue_wait_us: int | None = None
        exec_us: int | None = None

        if trigger_at is not None and submitted >= trigger_at:
            review_wait_us = _delta_us(trigger_at, submitted)
            if submitted > trigger_at:
                review_wait_intervals.append((trigger_at, submitted))
        else:
            unknown_fields.extend(["trigger_at", "review_wait_seconds"])

        if started_at is not None and submitted >= started_at:
            exec_us = _delta_us(started_at, submitted)
            if trigger_at is not None and started_at >= trigger_at:
                queue_wait_us = _delta_us(trigger_at, started_at)
            else:
                unknown_fields.append("queue_wait_seconds")
        else:
            unknown_fields.extend(["queue_wait_seconds", "execution_seconds"])

        # Follow-up correction window and re-CI on the next revision(s) after blocking feedback.
        follow_up_corr_us: int | None = None
        re_ci_us: int | None = None
        next_head: str | None = None
        if is_blocking:
            # Only a genuine complete non-advisory approval decision by the same reviewer on the same HEAD
            # (and matching base/baseSha for custom reviews) supersedes a blocking review.
            def _same_base_eligible(other_row: dict[str, Any]) -> bool:
                if actor != "custom":
                    return True
                if row.get("base") and other_row.get("base") != row["base"]:
                    return False
                if row.get("baseSha") and other_row.get("baseSha") != row["baseSha"]:
                    return False
                if head and head == pr_head_sha:
                    # Resolve final-head eligibility from the reconstructed terminal view (historical base),
                    # never from live pr.base.sha which advances after merge.
                    return terminal_final_current.get((other_row.get("source"), other_row.get("id"))) is True
                return True

            same_head_supersede = [
                other["submitted_dt"]
                for other in combined_items
                if other["kind"] == "review"
                and other["submitted_dt"] > submitted
                and str(other["row"].get("actor") or UNKNOWN) == actor
                and str(other["row"].get("head") or "") == head
                and not other["row"].get("advisory")
                and not other["row"].get("benchmark")
                and REV.approved(other["row"])
                and _same_base_eligible(other["row"])
            ]
            supersede_at = same_head_supersede[0] if same_head_supersede else None

            next_review_times = [
                other["submitted_dt"]
                for other in combined_items
                if other["submitted_dt"] > submitted and other["row"].get("head") != head
            ]
            next_review_cutoff = next_review_times[0] if next_review_times else window_end
            if supersede_at is not None and supersede_at < next_review_cutoff:
                next_review_cutoff = supersede_at

            # Prefer explicit PR push/check transitions over raw Git commit timestamps, and detect
            # backdated local commits (later revision in PR whose commit date predates feedback).
            cur_rev_idx = rev_index_by_sha.get(head, 0)
            def _is_forward_bound(b: tuple[datetime, str, str]) -> bool:
                if not b[1] or b[1] == head:
                    return False
                # Server-observed push transitions are always authoritative even if local commit date was backdated.
                if b[2] in ("force_push", "check_run_started"):
                    return True
                return rev_index_by_sha.get(b[1], cur_rev_idx + 1) >= cur_rev_idx

            next_bounds = [
                b for b in bounds
                if submitted < b[0] <= next_review_cutoff and _is_forward_bound(b)
            ]
            if not next_bounds and supersede_at is None:
                next_bounds = [
                    b for b in bounds
                    if b[0] > submitted and _is_forward_bound(b)
                ]

            later_revisions = [
                r for r in revisions
                if r.get("head_sha") and r["head_sha"] != head and r.get("index", 0) > cur_rev_idx
            ]

            if next_bounds:
                burst_bounds = [b for b in next_bounds if b[0] <= next_review_cutoff] or [next_bounds[0]]
                # Prefer platform-observed push transitions (force_push > check_run_started) over embedded Git
                # commit dates for the same SHA, then take the final head in the fix burst.
                _src_rank = {"force_push": 0, "check_run_started": 1, "ready_for_review": 2}
                by_head_best: dict[str, tuple[int, datetime, str]] = {}
                for b_ts, b_sha, b_src in burst_bounds:
                    cand = (_src_rank.get(b_src, 3), b_ts, b_src)
                    prev_b = by_head_best.get(b_sha)
                    if prev_b is None or cand < prev_b:
                        by_head_best[b_sha] = cand
                ordered_burst = sorted(
                    ((sha, info[1], info[2]) for sha, info in by_head_best.items()),
                    key=lambda x: (x[1], x[0]),
                )
                next_head, burst_end_ts, burst_end_src = ordered_burst[-1]
                follow_up_corr_us = _delta_us(submitted, burst_end_ts)
                correction_intervals.append((submitted, burst_end_ts))
                if burst_end_src in ("commit", "timeline_commit", "committed"):
                    unknown_fields.append("revision_push_time_estimated")
                burst_heads = [sha for sha, _ts, _src in ordered_burst]
                if checked_revisions is not None:
                    heads_checked = check_runs_available and all(bh in checked_revisions for bh in burst_heads)
                elif expected_revisions_count > 1:
                    heads_checked = False
                else:
                    heads_checked = check_runs_available
                if heads_checked:
                    burst_ci: list[tuple[datetime, datetime]] = []
                    for bh in burst_heads:
                        burst_ci.extend(ci_by_head.get(bh, []))
                    re_ci_us = sum_intervals_us(burst_ci)
                else:
                    unknown_fields.append("re_ci_seconds")
            elif supersede_at is not None:
                # Blocking review was superseded on the same HEAD (and base); close cleanly.
                if supersede_at > submitted:
                    follow_up_corr_us = _delta_us(submitted, supersede_at)
                    correction_intervals.append((submitted, supersede_at))
            elif later_revisions:
                # A follow-up revision exists (e.g., locally committed before feedback and pushed later without
                # a server push/check timestamp). Leave transition duration unknown instead of extending to merge.
                next_head = later_revisions[0]["head_sha"]
                unknown_fields.extend(["follow_up_correction_seconds", "revision_push_time_unknown"])
                if checked_revisions is not None:
                    next_head_checked = check_runs_available and (next_head in checked_revisions)
                elif expected_revisions_count > 1:
                    next_head_checked = False
                else:
                    next_head_checked = check_runs_available
                if next_head_checked:
                    re_ci_us = sum_intervals_us(ci_by_head.get(next_head, []))
                else:
                    unknown_fields.append("re_ci_seconds")
            else:
                if window_end > submitted:
                    follow_up_corr_us = _delta_us(submitted, window_end)
                    correction_intervals.append((submitted, window_end))
                if not check_runs_available:
                    unknown_fields.append("re_ci_seconds")

        known_parts = [x for x in (review_wait_us, follow_up_corr_us, re_ci_us) if x is not None]
        total_overhead_us = sum(known_parts) if known_parts else None

        per_review_rows.append({
            "review_ref": {
                "source": "failure" if is_failure else row.get("source"),
                "id": row.get("id"),
                "actor": actor,
                "head": head or None,
                "round": row.get("round"),
                "state": state,
                "advisory": bool(row.get("advisory")),
                "outcome": "failed" if is_failure else "completed",
            },
            "trigger_at": fmt_ts(trigger_at),
            "trigger_source": trigger_source,
            "started_at": fmt_ts(started_at),
            "submitted_at": fmt_ts(submitted),
            "queue_wait_seconds": _us_to_seconds(queue_wait_us) if queue_wait_us is not None else None,
            "execution_seconds": _us_to_seconds(exec_us) if exec_us is not None else None,
            "review_wait_seconds": _us_to_seconds(review_wait_us) if review_wait_us is not None else None,
            "follow_up_head": next_head,
            "follow_up_correction_seconds": _us_to_seconds(follow_up_corr_us) if follow_up_corr_us is not None else None,
            "re_ci_seconds": _us_to_seconds(re_ci_us) if re_ci_us is not None else None,
            "total_known_overhead_seconds": _us_to_seconds(total_overhead_us) if total_overhead_us is not None else None,
            "unknown_fields": sorted(set(unknown_fields)),
            "_review_wait_us": review_wait_us,
            "_total_overhead_us": total_overhead_us,
        })
        last_submitted_by_actor[actor] = (submitted, head)

    # Also capture correction intervals triggered by failed CI (ending on same-HEAD recovery or next push) or `review:needs-changes`.
    needs_changes_start: datetime | None = None
    for ev in events:
        ts = parse_ts(_event_timestamp(ev))
        if ts is None or ts < window_start or ts > window_end:
            continue
        lname = (ev.get("label") or {}).get("name") or ""
        if ev.get("event") == "labeled" and lname == "review:needs-changes":
            if needs_changes_start is None:
                needs_changes_start = ts
        elif ev.get("event") == "unlabeled" and lname == "review:needs-changes":
            if needs_changes_start is not None and ts > needs_changes_start:
                correction_intervals.append((needs_changes_start, ts))
            needs_changes_start = None
    if needs_changes_start is not None and window_end > needs_changes_start:
        next_b = [b[0] for b in bounds if b[0] > needs_changes_start]
        correction_intervals.append((needs_changes_start, next_b[0] if next_b else window_end))

    # Share the canonical cutoff-aware attempt model from build_verification so an older overlapping
    # failure finishing after a newer passing attempt NEVER opens a superseded correction window,
    # and app-bound required checks only consider attempts from their bound app.
    req_specs = verif_state.get("req_specs")
    known_req_policy = isinstance(req_specs, list)
    req_apps_by_name: dict[str, set[str | int | None]] = {}
    if known_req_policy:
        for spec in req_specs:
            req_apps_by_name.setdefault(spec["context"], set()).add(spec.get("app"))
    all_attempts_by_key = verif_state.get("all_attempts_by_key") or {}
    gov_contexts = (REV.GATE_CONTEXT, REV.PROVENANCE_CONTEXT)
    for (_chead, cname), attempts in all_attempts_by_key.items():
        if cname in gov_contexts:
            continue
        if known_req_policy and cname not in req_apps_by_name:
            continue
        if known_req_policy:
            allowed_apps = req_apps_by_name[cname]
            groups: list[list[dict[str, Any]]] = []
            if None in allowed_apps:
                groups.append(attempts)
            for bound_app in sorted(allowed_apps - {None}, key=str):
                scoped = [a for a in attempts if bound_app in _check_app_keys(a)]
                if scoped:
                    groups.append(scoped)
        else:
            groups = [attempts]

        for grp in groups:
            ordered_att = sorted(grp, key=lambda a: a["order_key"])
            for idx, att in enumerate(ordered_att):
                if att["category"] != "ci" and not (known_req_policy and cname in req_apps_by_name):
                    continue
                if str(att["conclusion"] or "").lower() not in ("failure", "timed_out"):
                    continue
                fail_ts = att.get("completed_dt")
                if fail_ts is None or fail_ts < window_start or fail_ts > window_end:
                    continue
                newer_passing = [
                    other for other in ordered_att[idx + 1:]
                    if str(other["conclusion"] or "").lower() in GITHUB_PASSING_CHECK_CONCLUSIONS
                    and other.get("completed_dt") is not None
                ]
                if any(other["completed_dt"] <= fail_ts for other in newer_passing):
                    continue
                end_candidates = [window_end]
                next_b = [b[0] for b in bounds if b[0] > fail_ts]
                if next_b:
                    end_candidates.append(next_b[0])
                later_recoveries = [other["completed_dt"] for other in newer_passing if other["completed_dt"] > fail_ts]
                if later_recoveries:
                    end_candidates.append(min(later_recoveries))
                end_ts = min(end_candidates)
                if end_ts > fail_ts:
                    correction_intervals.append((fail_ts, end_ts))

    # Pending review wait if `review:needed` is still open at window_end (censored PR).
    review_needed_since: datetime | None = None
    for ev in events:
        ts = parse_ts(_event_timestamp(ev))
        if ts is None or ts < window_start or ts > window_end:
            continue
        lname = (ev.get("label") or {}).get("name") or ""
        if ev.get("event") == "labeled" and lname == "review:needed":
            review_needed_since = ts
        elif ev.get("event") == "unlabeled" and lname == "review:needed":
            review_needed_since = None
    if review_needed_since is not None and window_end > review_needed_since:
        review_wait_intervals.append((review_needed_since, window_end))

    # Aggregate per-reviewer stats using exact integer microseconds to prevent rounding drift.
    by_reviewer_us: dict[str, dict[str, int]] = {}
    by_reviewer: dict[str, dict[str, Any]] = {}
    waits_by_reviewer: dict[str, list[int | float]] = {}
    reviewer_has_oh: set[str] = set()
    total_oh_us = 0
    has_any_oh = False
    for entry in per_review_rows:
        actor = entry["review_ref"]["actor"]
        bucket = by_reviewer.setdefault(actor, {
            "reviews": 0,
            "blocking_reviews": 0,
            "failed_reviews": 0,
            "unknown_wait_count": 0,
            "total_review_wait_seconds": 0,
            "median_review_wait_seconds": None,
            "p90_review_wait_seconds": None,
            "total_known_overhead_seconds": None,
        })
        acc = by_reviewer_us.setdefault(actor, {"wait_us": 0, "oh_us": 0})
        bucket["reviews"] += 1
        if entry["review_ref"]["outcome"] == "failed":
            bucket["failed_reviews"] += 1
        elif entry["review_ref"]["state"] in REV.BLOCKING_STATES:
            bucket["blocking_reviews"] += 1
        rw_us = entry.pop("_review_wait_us")
        oh_us = entry.pop("_total_overhead_us")
        if rw_us is None:
            bucket["unknown_wait_count"] += 1
        else:
            waits_by_reviewer.setdefault(actor, []).append(_us_to_seconds(rw_us))
            acc["wait_us"] += rw_us
        if oh_us is not None:
            acc["oh_us"] += oh_us
            total_oh_us += oh_us
            reviewer_has_oh.add(actor)
            has_any_oh = True

    for actor, bucket in by_reviewer.items():
        wlist = waits_by_reviewer.get(actor, [])
        bucket["median_review_wait_seconds"] = _percentile(wlist, 0.50)
        bucket["p90_review_wait_seconds"] = _percentile(wlist, 0.90)
        bucket["total_review_wait_seconds"] = _us_to_seconds(by_reviewer_us[actor]["wait_us"])
        bucket["total_known_overhead_seconds"] = (
            _us_to_seconds(by_reviewer_us[actor]["oh_us"]) if actor in reviewer_has_oh else None
        )

    all_review_sources = reviews_available and comments_available
    any_review_source = reviews_available or comments_available
    oh_status = "measured" if all_review_sources else ("partial" if any_review_source else UNKNOWN)
    if has_any_oh:
        total_known_oh: int | float | None = _us_to_seconds(total_oh_us)
    elif not per_review_rows and all_review_sources:
        total_known_oh = 0
    else:
        total_known_oh = None
    overhead_summary = {
        "status": oh_status,
        "reviews_count": len(per_review_rows),
        "total_known_overhead_seconds": total_known_oh,
        "by_reviewer": by_reviewer,
        "reviews": per_review_rows,
    }
    return (
        clip_intervals(review_wait_intervals, window_start, window_end),
        clip_intervals(correction_intervals, window_start, window_end),
        overhead_summary,
    )


def _extract_merge_wait_with_reviews(
    pr: dict[str, Any],
    evidence: dict[str, Any],
    reconstruction: dict[str, Any],
    verification: dict[str, Any],
    verif_state: dict[str, Any],
    owner_wait_intervals: list[tuple[datetime, datetime]],
    draft_intervals: list[tuple[datetime, datetime]],
    window_start: datetime,
    window_end: datetime,
) -> list[tuple[datetime, datetime]]:
    view = (
        reconstruction.get("atMerge")
        if reconstruction.get("merged")
        else reconstruction.get("atClose") or reconstruction.get("latest")
    ) or {}
    approved_final = bool(view.get("approvedOnFinal"))
    gate = view.get("gate")
    gate_state = gate.get("state") if isinstance(gate, dict) else None
    gate_ok = gate_state == "success"

    # An explicit non-success review gate blocks merge readiness even if a review approved.
    if gate is not None and not gate_ok:
        return []
    if not approved_final and not gate_ok:
        return []

    # Check effective verification outcomes using the shared canonical verification model.
    req_specs = verif_state.get("req_specs")
    known_req_policy = isinstance(req_specs, list)
    passing_coverages = (
        "verified",
        "verified_against_current_policy",
        "verified_against_policy_snapshot",
        "matched_unattested",
        "matched_unattested_against_current_policy",
    )
    if known_req_policy:
        if req_specs and verification.get("required_checks_coverage") not in passing_coverages:
            return []
    else:
        summary = verification.get("final_head_summary") or {}
        if summary.get("failed", 0) > 0:
            return []

    head = str((pr.get("head") or {}).get("sha") or "")
    submitted_lookup = {
        (r.get("source"), r.get("id")): parse_ts(r.get("submitted"))
        for r in (evidence.get("evidence") or [])
    }

    # Only decision-bearing, non-advisory, current reviews affect readiness timing (late COMMENTED does not).
    latest_by_actor: dict[str, tuple[datetime, str]] = {}
    candidates: list[datetime] = []
    for row in view.get("finalRevision") or []:
        if row.get("advisory") or row.get("current") is not True:
            continue
        state = str(row.get("state") or "").lower()
        if state not in REV.DECISION_STATES:
            continue
        if row.get("benchmark"):
            continue
        if state == "approved" and not REV.approved(row):
            continue
        if REV._is_incomplete_row(row) and state not in REV.BLOCKING_STATES:
            continue
        ts = submitted_lookup.get((row.get("source"), row.get("id")))
        if ts is not None and window_start <= ts <= window_end:
            prev = latest_by_actor.get(str(row.get("actor")))
            if prev is None or ts >= prev[0]:
                latest_by_actor[str(row.get("actor"))] = (ts, state)
            candidates.append(ts)
    if any(st in REV.BLOCKING_STATES for _ts, st in latest_by_actor.values()):
        return []

    if gate_ok and isinstance(gate, dict):
        gts = parse_ts(gate.get("at"))
        if gts is not None and window_start <= gts <= window_end:
            candidates.append(gts)

    # Use the EXACT SAME effective attempts chosen by build_verification (including required review_bot checks!).
    eff_cr_by_head = verif_state.get("effective_check_runs_by_head") or {}
    eff_by_name_app = verif_state.get("effective_final_by_name_app") or {}
    eff_statuses = verif_state.get("effective_statuses") or {}

    gov_contexts = (REV.GATE_CONTEXT, REV.PROVENANCE_CONTEXT)
    if known_req_policy:
        for spec in req_specs:
            rname = spec["context"]
            rapp = spec.get("app")
            if rname not in gov_contexts:
                if rapp:
                    att = eff_by_name_app.get((rname, rapp))
                    if att and str(att["conclusion"] or "").lower() in GITHUB_PASSING_CHECK_CONCLUSIONS:
                        comp = att.get("completed_dt") or att.get("started_dt")
                        if comp is not None and window_start <= comp <= window_end:
                            candidates.append(comp)
                else:
                    eff_cr = eff_cr_by_head.get((head, rname))
                    if eff_cr and str(eff_cr[1]["conclusion"] or "").lower() in GITHUB_PASSING_CHECK_CONCLUSIONS:
                        comp = eff_cr[1].get("completed_dt") or eff_cr[1].get("started_dt")
                        if comp is not None and window_start <= comp <= window_end:
                            candidates.append(comp)
            if rname in eff_statuses:
                st_eff = eff_statuses[rname][1]
                if (not rapp or _norm_app(st_eff.get("app")) == rapp) and str(st_eff.get("conclusion") or "").lower() == "success":
                    comp = st_eff.get("completed_dt")
                    if comp is not None and window_start <= comp <= window_end:
                        candidates.append(comp)
    else:
        for (h, _rname), (_k, att) in eff_cr_by_head.items():
            if h != head or att.get("category") not in ("ci", "governance"):
                continue
            if str(att.get("conclusion") or "").lower() in GITHUB_PASSING_CHECK_CONCLUSIONS:
                comp = att.get("completed_dt") or att.get("started_dt")
                if comp is not None and window_start <= comp <= window_end:
                    candidates.append(comp)
        for _ctx, (_k, st_eff) in eff_statuses.items():
            if str(st_eff.get("conclusion") or "").lower() == "success":
                comp = st_eff.get("completed_dt")
                if comp is not None and window_start <= comp <= window_end:
                    candidates.append(comp)

    for _s, e in owner_wait_intervals:
        if e < window_end:
            candidates.append(e)
        elif e == window_end:
            return []

    if not candidates:
        return []
    ready_at = max(candidates)
    if window_end <= ready_at:
        return []
    # Exclude draft intervals so converting an approved PR back to draft never accrues merge_wait.
    return subtract_intervals([(ready_at, window_end)], draft_intervals)


def compute_timing(
    pr: dict[str, Any],
    evidence: dict[str, Any],
    reconstruction: dict[str, Any],
    verification: dict[str, Any],
    verif_state: dict[str, Any],
    events: list[dict[str, Any]],
    comments: list[dict[str, Any]],
    reviews: list[dict[str, Any]],
    check_runs: list[dict[str, Any]],
    revisions: list[dict[str, Any]],
    *,
    owner_logins: set[str],
    agent_spans: list[dict[str, Any]] | None = None,
    observed_at: datetime | None = None,
    review_bot: str | None = None,
    timeline_available: bool = True,
    issue_events_available: bool = True,
    comments_available: bool = True,
    reviews_available: bool = True,
    check_runs_available: bool = True,
    statuses_available: bool = True,
    checked_revisions: set[str] | None = None,
    missing_data: list[dict[str, Any]],
) -> dict[str, Any]:
    anomalies: list[dict[str, Any]] = []
    window_start = parse_ts(pr.get("created_at"))
    merged_dt = parse_ts(pr.get("merged_at"))
    closed_dt = parse_ts(pr.get("closed_at"))
    censored = merged_dt is None and closed_dt is None
    window_end = merged_dt or closed_dt or observed_at or datetime.now(timezone.utc)

    if window_start is None or window_end is None or window_end < window_start:
        reason = "missing_pr_created_at" if window_start is None else "inverted_pr_window"
        missing_data.append({
            "section": "timing",
            "field": "pr_window",
            "reason": reason,
            "detail": None,
        })
        return {
            "status": UNKNOWN,
            "window": {
                "start": fmt_ts(window_start),
                "end": fmt_ts(window_end),
                "censored": censored,
                "total_pr_elapsed_seconds": None,
            },
            "timeline_partition": {
                b: {"seconds": None, "status": UNKNOWN, "reason": reason}
                for b in BUCKET_PRIORITY
            },
            "category_totals": {},
            "parallel_overlap_seconds": None,
            "unknown_accounting": {
                "pre_pr_active_work": {"seconds": None, "status": UNKNOWN, "reason": reason},
                "unattributed_pr_seconds": None,
                "unseparated_active_vs_wait_seconds": None,
                "unknown_intervals": [],
            },
            "owner_interruptions": {
                "status": UNKNOWN,
                "owner_logins_configured": sorted(owner_logins),
                "mid_flight_count": None,
                "total_owner_actions": None,
                "by_category": {},
                "owner_wait_seconds": None,
                "events": [],
            },
            "per_review_overhead": {
                "status": UNKNOWN,
                "reviews_count": 0,
                "total_known_overhead_seconds": None,
                "by_reviewer": {},
                "reviews": [],
            },
            "anomalies": anomalies,
        }

    total_us = _delta_us(window_start, window_end)

    spans_status, spans_reason, active_intervals, pre_pr_spans = _parse_agent_spans(
        agent_spans, window_start, window_end, anomalies
    )
    spans_provided = spans_status in ("measured", "partial")
    draft_intervals = _extract_draft_intervals(pr, events, window_start, window_end)
    owner_intervals, owner_interruptions, hold_perm_uncertain = _extract_owner_wait_and_interruptions(
        events,
        comments,
        reviews,
        window_start,
        window_end,
        owner_logins,
        timeline_available=timeline_available,
        issue_events_available=issue_events_available,
        comments_available=comments_available,
        reviews_available=reviews_available,
    )
    if hold_perm_uncertain:
        missing_data.append({
            "section": "timing",
            "field": "owner_wait",
            "reason": "owner_hold_resolver_permission_unverified",
            "detail": None,
        })
    ci_intervals, ci_by_head, _failed_ci_runs, _passed_ci_by_key = _extract_ci_intervals(
        check_runs, window_start, window_end, anomalies, review_bot=review_bot
    )
    expected_shas = {r["head_sha"] for r in revisions if isinstance(r.get("head_sha"), str) and r["head_sha"]}
    review_intervals, correction_intervals, per_review_overhead = _analyze_reviews_and_corrections(
        pr,
        evidence,
        reconstruction,
        events,
        comments,
        check_runs,
        revisions,
        ci_by_head,
        verif_state,
        draft_intervals,
        window_start,
        window_end,
        review_bot=review_bot,
        reviews_available=reviews_available,
        comments_available=comments_available,
        check_runs_available=check_runs_available,
        checked_revisions=checked_revisions,
        expected_revisions_count=len(expected_shas),
    )
    merge_intervals_list = _extract_merge_wait_with_reviews(
        pr,
        evidence,
        reconstruction,
        verification,
        verif_state,
        owner_intervals,
        draft_intervals,
        window_start,
        window_end,
    )

    # Determine aggregate CI completeness independently from final-head availability so we retain
    # observed intervals on partial coverage, propagate missing revision coverage into missing_data,
    # and require affirmative per-revision coverage for multi-revision snapshots.
    unchecked_shas: set[str] = set()
    if checked_revisions is not None:
        any_ci_observed = bool(checked_revisions) or bool(ci_intervals)
        unchecked_shas = expected_shas - checked_revisions
        all_shas_checked = check_runs_available and not unchecked_shas
    elif len(expected_shas) > 1:
        any_ci_observed = check_runs_available or bool(ci_intervals)
        unchecked_shas = set(expected_shas)
        all_shas_checked = False
    else:
        any_ci_observed = check_runs_available or bool(ci_intervals)
        all_shas_checked = check_runs_available
    has_prior_ci_gap = any(
        m.get("section") == "verification"
        and (
            m.get("reason") in ("prior_revisions_truncated", "disabled_by_flag")
            or str(m.get("field") or "").startswith("check_runs:")
        )
        for m in missing_data
    )
    if unchecked_shas and not has_prior_ci_gap and check_runs_available:
        missing_data.append({
            "section": "verification",
            "field": "prior_check_runs",
            "reason": "missing_revision_check_runs",
            "detail": f"unchecked={len(unchecked_shas)}",
        })
    if not any_ci_observed:
        ci_status = UNKNOWN
        ci_reason: str | None = "check_runs_unavailable"
    elif all_shas_checked and not has_prior_ci_gap:
        ci_status = "measured"
        ci_reason = None
    else:
        ci_status = "partial"
        ci_reason = (
            "final_head_check_runs_unavailable"
            if not check_runs_available
            else "prior_revision_check_runs_incomplete"
        )

    bucket_intervals: dict[str, list[tuple[datetime, datetime]]] = {
        "active_agent_work": active_intervals,
        "owner_wait": owner_intervals,
        "ci_wait": ci_intervals if ci_status != UNKNOWN else [],
        "review_wait": review_intervals,
        "correction_wait": correction_intervals,
        "merge_wait": merge_intervals_list,
    }

    # Exact microsecond sweep-line partition across [window_start, window_end].
    points: set[datetime] = {window_start, window_end}
    for ivs in bucket_intervals.values():
        for s, e in ivs:
            points.add(s)
            points.add(e)
    for s, e in draft_intervals:
        points.add(s)
        points.add(e)
    sorted_pts = sorted(points)

    def _covers(ivs: list[tuple[datetime, datetime]], s: datetime, e: datetime) -> bool:
        for a, b in ivs:
            if a <= s and e <= b:
                return True
            if a > s:
                break
        return False

    partition_us: dict[str, int] = {b: 0 for b in BUCKET_PRIORITY}
    unknown_segments: list[dict[str, Any]] = []

    for i in range(len(sorted_pts) - 1):
        seg_s, seg_e = sorted_pts[i], sorted_pts[i + 1]
        if seg_e <= seg_s:
            continue
        seg_us = _delta_us(seg_s, seg_e)
        chosen = "unknown"
        for b in BUCKET_PRIORITY[:-1]:
            if _covers(bucket_intervals[b], seg_s, seg_e):
                chosen = b
                break
        partition_us[chosen] += seg_us
        if chosen == "unknown":
            if _covers(draft_intervals, seg_s, seg_e):
                ureason = "draft_without_agent_telemetry" if not spans_provided else "draft_idle"
            elif not timeline_available:
                ureason = "missing_timeline_events"
            else:
                ureason = "unattributed_pr_gap"
            if unknown_segments and unknown_segments[-1]["end"] == fmt_ts(seg_s) and unknown_segments[-1]["reason"] == ureason:
                unknown_segments[-1]["end"] = fmt_ts(seg_e)
                prev_us = unknown_segments[-1]["_us"] + seg_us
                unknown_segments[-1]["_us"] = prev_us
                unknown_segments[-1]["seconds"] = _us_to_seconds(prev_us)
            else:
                unknown_segments.append({
                    "start": fmt_ts(seg_s),
                    "end": fmt_ts(seg_e),
                    "seconds": _us_to_seconds(seg_us),
                    "reason": ureason,
                    "_us": seg_us,
                })

    for seg in unknown_segments:
        seg.pop("_us", None)

    req_unattested = bool(verif_state.get("req_specs")) and not bool(
        verification.get("required_checks_source_attested")
    )
    app_coverage_unverified = verif_state.get("app_coverage_unverified")
    has_push_unknown = any(
        "revision_push_time_unknown" in (r.get("unknown_fields") or [])
        for r in (per_review_overhead.get("reviews") or [])
    )
    has_push_estimated = any(
        "revision_push_time_estimated" in (r.get("unknown_fields") or [])
        for r in (per_review_overhead.get("reviews") or [])
    )
    push_time_reason = (
        "revision_push_time_unknown"
        if has_push_unknown
        else "revision_push_time_estimated"
        if has_push_estimated
        else None
    )
    if push_time_reason:
        missing_data.append({
            "section": "timing",
            "field": "correction_wait",
            "reason": push_time_reason,
            "detail": None,
        })
    owner_all_sources = (
        timeline_available
        and issue_events_available
        and comments_available
        and reviews_available
        and not hold_perm_uncertain
    )
    review_all_sources = (
        timeline_available
        and issue_events_available
        and reviews_available
        and comments_available
        and ci_status == "measured"
    )
    corr_all_sources = (
        spans_status == "measured"
        and timeline_available
        and issue_events_available
        and reviews_available
        and comments_available
        and ci_status == "measured"
        and not push_time_reason
        and not app_coverage_unverified
    )
    merge_all_sources = (
        timeline_available
        and issue_events_available
        and reviews_available
        and comments_available
        and ci_status == "measured"
        and statuses_available
        and not req_unattested
        and not app_coverage_unverified
        and not hold_perm_uncertain
    )

    timeline_partition: dict[str, dict[str, Any]] = {}
    for b in BUCKET_PRIORITY:
        if b == "active_agent_work" and not spans_provided:
            timeline_partition[b] = {
                "seconds": None,
                "status": UNKNOWN,
                "reason": spans_reason or "no_agent_session_telemetry",
            }
        elif b == "active_agent_work" and spans_status == "partial":
            timeline_partition[b] = {
                "seconds": _us_to_seconds(partition_us[b]),
                "status": "partial",
                "reason": spans_reason,
            }
        elif b == "ci_wait" and ci_status == UNKNOWN:
            timeline_partition[b] = {
                "seconds": None,
                "status": UNKNOWN,
                "reason": ci_reason or "check_runs_unavailable",
            }
        elif b == "ci_wait" and ci_status == "partial":
            timeline_partition[b] = {
                "seconds": _us_to_seconds(partition_us[b]),
                "status": "partial",
                "reason": ci_reason,
            }
        elif b == "correction_wait" and spans_status != "measured" and partition_us[b] > 0:
            timeline_partition[b] = {
                "seconds": _us_to_seconds(partition_us[b]),
                "status": "partial",
                "reason": (
                    "includes_potentially_unmeasured_active_agent_work"
                    if spans_status == "partial"
                    else "includes_unmeasured_active_agent_work"
                ),
            }
        elif b == "correction_wait":
            entry_cw: dict[str, Any] = {
                "seconds": _us_to_seconds(partition_us[b]),
                "status": "measured" if corr_all_sources else "partial",
            }
            if push_time_reason:
                entry_cw["reason"] = push_time_reason
            elif app_coverage_unverified:
                entry_cw["reason"] = "required_check_app_policy_interval_unverified"
            timeline_partition[b] = entry_cw
        elif b == "owner_wait":
            entry_ow: dict[str, Any] = {
                "seconds": _us_to_seconds(partition_us[b]),
                "status": "measured" if owner_all_sources else "partial",
            }
            if hold_perm_uncertain:
                entry_ow["reason"] = "owner_hold_resolver_permission_unverified"
            timeline_partition[b] = entry_ow
        elif b == "review_wait":
            timeline_partition[b] = {
                "seconds": _us_to_seconds(partition_us[b]),
                "status": "measured" if review_all_sources else "partial",
            }
        elif b == "merge_wait":
            entry_mw: dict[str, Any] = {
                "seconds": _us_to_seconds(partition_us[b]),
                "status": "measured" if merge_all_sources else "partial",
            }
            if req_unattested:
                entry_mw["reason"] = "required_checks_source_unattested"
            elif app_coverage_unverified:
                entry_mw["reason"] = "required_check_app_at_cutoff_unverified"
            elif hold_perm_uncertain:
                entry_mw["reason"] = "owner_hold_resolver_permission_unverified"
            timeline_partition[b] = entry_mw
        elif b == "unknown":
            timeline_partition[b] = {
                "seconds": _us_to_seconds(partition_us[b]),
                "status": "explicit_unknown",
            }
        else:
            timeline_partition[b] = {
                "seconds": _us_to_seconds(partition_us[b]),
                "status": "measured" if timeline_available else "partial",
            }

    # Raw non-exclusive category totals & parallel overlap.
    category_totals: dict[str, Any] = {}
    raw_measured_us = 0
    partition_measured_us = 0
    for b in BUCKET_PRIORITY[:-1]:
        if b == "active_agent_work" and not spans_provided:
            category_totals[b] = None
            continue
        if b == "ci_wait" and ci_status == UNKNOWN:
            category_totals[b] = None
            continue
        raw_us = sum_intervals_us(bucket_intervals[b])
        category_totals[b] = _us_to_seconds(raw_us)
        raw_measured_us += raw_us
        partition_measured_us += partition_us[b]

    overlap_us = max(0, raw_measured_us - partition_measured_us)

    if spans_provided:
        pre_pr_out: dict[str, Any] = {
            "seconds": _us_to_seconds(sum_intervals_us(pre_pr_spans)),
            "status": spans_status,
        }
        if spans_reason:
            pre_pr_out["reason"] = spans_reason
        if spans_status == "partial":
            # Partially rejected spans leave remaining correction_wait potentially unseparated and record incomplete.
            unseparated_us = partition_us["correction_wait"]
            missing_data.append({
                "section": "timing",
                "field": "active_agent_work",
                "reason": spans_reason or "some_agent_spans_invalid",
                "detail": "One or more agent activity spans were rejected; active work and correction separation are partial.",
            })
        else:
            unseparated_us = 0
    else:
        pre_pr_out = {
            "seconds": None,
            "status": UNKNOWN,
            "reason": spans_reason or "no_agent_session_telemetry",
        }
        unseparated_us = partition_us["correction_wait"]
        missing_data.append({
            "section": "timing",
            "field": "active_agent_work",
            "reason": spans_reason or "no_agent_session_telemetry",
            "detail": "Pre-PR and in-PR active agent work require valid automatic session spans (--agent-spans).",
        })

    all_timing_ready = (
        spans_status == "measured"
        and merge_all_sources
        and not push_time_reason
        and not censored
    )
    return {
        "status": "measured" if all_timing_ready else "partial",
        "window": {
            "start": fmt_ts(window_start),
            "end": fmt_ts(window_end),
            "censored": censored,
            "total_pr_elapsed_seconds": _us_to_seconds(total_us),
        },
        "timeline_partition": timeline_partition,
        "category_totals": category_totals,
        "parallel_overlap_seconds": _us_to_seconds(overlap_us),
        "unknown_accounting": {
            "pre_pr_active_work": pre_pr_out,
            "unattributed_pr_seconds": _us_to_seconds(partition_us["unknown"]),
            "unseparated_active_vs_wait_seconds": _us_to_seconds(unseparated_us),
            "unknown_intervals": unknown_segments,
        },
        "owner_interruptions": owner_interruptions,
        "per_review_overhead": per_review_overhead,
        "anomalies": anomalies,
    }


# ---------------------------------------------------------------------------
# Top-level record assembly & digest
# ---------------------------------------------------------------------------

def record_digest(record: dict[str, Any]) -> str:
    """Deterministic SHA-256-12 over normalized record content, excluding ephemeral/ledger metadata."""
    stable = {
        k: v
        for k, v in record.items()
        if k not in ("record_digest", "collected_at", "first_observed_at", "last_observed_at", "source_watermark")
    }
    authorship = stable.get("authorship")
    if isinstance(authorship, dict) and (
        authorship.get("context_status") == "absent"
        and authorship.get("context_digest") is None
        and authorship.get("context_witness_status") == "not_applicable"
        and authorship.get("context") is None
    ):
        authorship = dict(authorship)
        for key in ("context_status", "context_digest", "context_witness_status", "context"):
            authorship.pop(key, None)
        stable["authorship"] = authorship
    verification = stable.get("verification")
    hosted = verification.get("hosted_workflow_revision_evidence") if isinstance(verification, dict) else None
    if (
        isinstance(hosted, dict)
        and hosted == {"trust": "platform_verified", "status": "unknown", "revisions": []}
    ):
        verification = dict(verification)
        verification.pop("hosted_workflow_revision_evidence", None)
        stable["verification"] = verification
    return REV.digest12(stable)


def build_delivery_record(
    repo: str,
    number: int,
    *,
    pr: dict[str, Any],
    reviews: list[dict[str, Any]],
    comments: list[dict[str, Any]],
    statuses: list[dict[str, Any]],
    statuses_head_sha: str | None = None,
    workflow_run_metadata: list[dict[str, Any]] | None = None,
    issue_events: list[dict[str, Any]] | None = None,
    timeline_events: list[dict[str, Any]] | None = None,
    check_runs: list[dict[str, Any]] | None = None,
    commits: list[dict[str, Any]] | None = None,
    repo_meta: dict[str, Any] | None = None,
    merge_commit_obj: dict[str, Any] | None = None,
    merge_base_sha: str | None = None,
    inventory: dict[str, Any] | None = None,
    central_reviewer: dict[str, Any] | None = None,
    review_bot: str | None = None,
    comment_edit_statuses: dict[str, str | None] | None = None,
    comment_edit_statuses_available: bool = False,
    owner_logins: set[str] | None = None,
    agent_spans: list[dict[str, Any]] | None = None,
    collected_at: str | None = None,
    observed_at: datetime | None = None,
    endpoint_errors: list[dict[str, Any]] | None = None,
    reviews_available: bool = True,
    comments_available: bool = True,
    issue_events_available: bool = True,
    timeline_available: bool = True,
    commits_available: bool = True,
    check_runs_available: bool = True,
    statuses_available: bool = True,
    checked_revisions: set[str] | None = None,
    include_collection_evidence: bool = False,
    compare_review_scope=None,
) -> dict[str, Any]:
    repo = validate_repo_slug(repo)
    if not _is_int(number) or number < 1:
        raise ValueError(f"PR number must be a positive integer, got {number!r}")
    if not isinstance(pr, dict):
        raise ValueError("PR payload must be a JSON object")

    owner_part, name_part = repo.split("/", 1)
    effective_owners = {o.lower() for o in (owner_logins or {owner_part}) if isinstance(o, str) and o}
    bot_login = _resolve_bot_login(review_bot, central_reviewer)

    missing_data: list[dict[str, Any]] = []
    for err in endpoint_errors or []:
        missing_data.append({
            "section": err.get("section", "collection"),
            "field": err.get("field", UNKNOWN),
            "reason": err.get("reason", "api_error"),
            "detail": sanitize_detail(err.get("detail")),
        })

    # 1. Deduplicate all incoming event/entity lists before joining.
    d_reviews, dup_reviews = dedupe_reviews(reviews or [])
    d_comments, dup_comments = dedupe_comments(comments or [])
    raw_head = pr.get("head")
    status_expected_head = raw_head.get("sha") if isinstance(raw_head, dict) else None
    endpoint_mismatch = statuses_head_sha is not None and (
        not isinstance(statuses_head_sha, str)
        or not REV.SHA_RE.fullmatch(statuses_head_sha)
        or not isinstance(status_expected_head, str)
        or not REV.SHA_RE.fullmatch(status_expected_head)
        or statuses_head_sha.lower() != status_expected_head.lower()
    )
    if endpoint_mismatch:
        statuses_available = False
        missing_data.append({
            "section": "verification",
            "field": "commit_statuses",
            "reason": "endpoint_head_mismatch",
            "detail": None,
        })
    bound_statuses = (
        []
        if endpoint_mismatch
        else REV.bind_statuses_to_head(statuses or [], statuses_head_sha, status_expected_head)
    )
    d_statuses, dup_statuses = dedupe_statuses(bound_statuses)
    d_checks, dup_checks = dedupe_check_runs(check_runs or [])
    d_commits, dup_commits = dedupe_commits(commits or [])
    d_events, dup_events = dedupe_events(issue_events or [], timeline_events or [])
    review_comments = [
        _comment_with_edit_status(
            comment, comment_edit_statuses, comment_edit_statuses_available
        )
        for comment in d_comments
        if isinstance(comment, dict)
    ]

    # 2. Review evidence & at-merge (or at-close for closed-unmerged PRs) reconstruction.
    evidence, reconstruction = collect_review_evidence_from_payloads(
        repo,
        number,
        pr,
        d_reviews,
        review_comments,
        d_statuses,
        d_events,
        review_bot=bot_login,
        comment_edit_statuses_available=False,
        merge_commit_obj=merge_commit_obj,
        merge_base_sha=merge_base_sha,
    )
    # For closed-unmerged PRs, reconstruct cutoff state at normalized closed_at so post-close events
    # cannot distort summaries, completeness, gate/provenance fields, or readiness.
    closed_dt = parse_ts(pr.get("closed_at"))
    report_ev, report_recon = evidence, reconstruction
    if not pr.get("merged_at") and closed_dt is not None:
        closed_iso = fmt_ts(closed_dt)
        post_close_base_changed = any(
            ev.get("event") == "base_ref_changed"
            and parse_ts(_event_timestamp(ev)) is not None
            and parse_ts(_event_timestamp(ev)) > closed_dt
            for ev in d_events
        )
        close_base_sha = (
            merge_base_sha
            if merge_base_sha is not None
            else (None if post_close_base_changed else (pr.get("base") or {}).get("sha"))
        )
        pr_at_close = dict(pr, merged_at=closed_iso)
        ev_close, recon_close = collect_review_evidence_from_payloads(
            repo,
            number,
            pr_at_close,
            d_reviews,
            review_comments,
            d_statuses,
            d_events,
            review_bot=bot_login,
            comment_edit_statuses_available=False,
            merge_commit_obj=None,
            merge_base_sha=close_base_sha,
        )
        if isinstance(recon_close.get("atMerge"), dict):
            reconstruction["atClose"] = recon_close["atMerge"]
            reconstruction["postClose"] = list(recon_close.get("postMerge") or [])
            reconstruction["missing"] = list(recon_close.get("missing") or [])
            reconstruction["absentGates"] = list(recon_close.get("absentGates") or [])
            reconstruction["exemptions"] = list(recon_close.get("exemptions") or [])
            reconstruction["changedSinceMerge"] = list(recon_close.get("changedSinceMerge") or [])
            report_ev, report_recon = ev_close, recon_close

    # Propagate completeness gaps directly from review-evidence.py's canonical reporter
    # (guarded against missing head_sha so malformed snapshots never crash with TypeError).
    if isinstance(central_reviewer, dict) and central_reviewer.get("status") == "unverified":
        missing_data.append({
            "section": "review_evidence",
            "field": "central_reviewer",
            "reason": central_reviewer.get("reason") or "unverified",
            "detail": None,
        })
    for gap in reconstruction.get("missing") or []:
        missing_data.append({
            "section": "review_evidence",
            "field": "at_merge_reconstruction",
            "reason": gap,
            "detail": None,
        })
    if isinstance(report_ev.get("head"), str) and report_ev["head"]:
        rev_report = REV.report([(report_ev, report_recon)], central_reviewer=central_reviewer)
        if rev_report["finalCoverage"]["uncovered"]:
            missing_data.append({
                "section": "review_evidence",
                "field": "final_coverage",
                "reason": "no_verified_final_revision_coverage",
                "detail": None,
            })
        if rev_report["finalCoverage"]["baseUnverified"]:
            missing_data.append({
                "section": "review_evidence",
                "field": "final_coverage",
                "reason": "final_custom_review_base_unverified",
                "detail": None,
            })
        for client_name, cstats in (rev_report.get("clients") or {}).items():
            if cstats.get("telemetryUnavailable") or cstats.get("provenanceMissing"):
                missing_data.append({
                    "section": "review_evidence",
                    "field": f"client:{client_name}",
                    "reason": "hosted_review_telemetry_unavailable",
                    "detail": f"telemetryUnavailable={cstats.get('telemetryUnavailable', 0)} provenanceMissing={cstats.get('provenanceMissing', 0)}",
                })
        for disc in rev_report.get("digestDiscrepancies") or []:
            missing_data.append({
                "section": "authorship",
                "field": "provenance_witness",
                "reason": disc.get("kind") or "digest_discrepancy",
                "detail": None,
            })
        for inv_row in rev_report.get("invalidEvidence") or []:
            missing_data.append({
                "section": "review_evidence",
                "field": f"comment:{inv_row.get('id')}",
                "reason": inv_row.get("reason") or "invalid_review_marker",
                "detail": None,
            })
    else:
        missing_data.append({
            "section": "pr",
            "field": "head.sha",
            "reason": "missing_or_invalid_head_sha",
            "detail": None,
        })
    review_summary = summarize_review_evidence(
        evidence,
        reconstruction,
        central_reviewer,
        include_cap_clear_eligibility=include_collection_evidence,
    )

    # 3. Repository metadata.
    rm = repo_meta if isinstance(repo_meta, dict) else {}
    if not rm:
        missing_data.append({
            "section": "repository",
            "field": "repository_metadata",
            "reason": "unavailable",
            "detail": None,
        })
    repository_section = {
        "repo": repo,
        "owner": owner_part,
        "name": name_part,
        "default_branch": rm.get("default_branch") or UNKNOWN,
        "visibility": rm.get("visibility") or ("private" if rm.get("private") is True else "public" if rm.get("private") is False else UNKNOWN),
        "private": rm.get("private") if isinstance(rm.get("private"), bool) else UNKNOWN,
        "archived": rm.get("archived") if isinstance(rm.get("archived"), bool) else UNKNOWN,
    }

    # 4. PR metadata (no raw body text).
    pr_head_sha = (pr.get("head") or {}).get("sha")
    pr_base_ref = (pr.get("base") or {}).get("ref")
    pr_base_sha = (pr.get("base") or {}).get("sha")
    merged_dt = parse_ts(pr.get("merged_at"))
    pr_labels = sorted(
        lbl["name"]
        for lbl in (pr.get("labels") or [])
        if isinstance(lbl, dict) and isinstance(lbl.get("name"), str)
    )
    pr_section = {
        "number": number,
        "url": pr.get("html_url") or f"https://github.com/{repo}/pull/{number}",
        "state": "merged" if pr.get("merged_at") else (pr.get("state") or UNKNOWN),
        "draft": pr.get("draft") if isinstance(pr.get("draft"), bool) else UNKNOWN,
        "created_at": fmt_ts(parse_ts(pr.get("created_at"))),
        "updated_at": fmt_ts(parse_ts(pr.get("updated_at"))),
        "closed_at": fmt_ts(parse_ts(pr.get("closed_at"))),
        "merged": bool(pr.get("merged_at")),
        "merged_at": fmt_ts(merged_dt),
        "base_ref": pr_base_ref or UNKNOWN,
        "base_sha": pr_base_sha,
        "head_sha": pr_head_sha,
        "merge_commit_sha": pr.get("merge_commit_sha"),
        "author_type": (pr.get("user") or {}).get("type") or UNKNOWN,
        "labels": pr_labels,
        "commits_count": pr.get("commits") if _is_int(pr.get("commits")) else None,
        "changed_files": pr.get("changed_files") if _is_int(pr.get("changed_files")) else None,
        "additions": pr.get("additions") if _is_int(pr.get("additions")) else None,
        "deletions": pr.get("deletions") if _is_int(pr.get("deletions")) else None,
    }

    # 5. Policy join by reference.
    policy_section = join_policy_reference(repo, pr, reconstruction, inventory, missing_data)

    # 6. Authorship join from pr-provenance:v1.
    authorship_section, claimed_revisions = extract_authorship(
        pr.get("body"),
        pr_head_sha,
        pr_section["author_type"],
        reconstruction,
        missing_data,
    )

    # 7. Verification join by reference (reconstructed at terminal cutoff: merged_at or closed_at).
    terminal_cutoff = merged_dt or closed_dt
    verification_section, verif_state = build_verification(
        d_checks,
        d_statuses,
        pr_head_sha,
        terminal_cutoff,
        policy_section,
        reconstruction,
        review_bot=bot_login,
        check_runs_available=check_runs_available,
        statuses_available=statuses_available,
        missing_data=missing_data,
    )
    hosted_base_ref = pr_base_ref
    if terminal_cutoff is not None and any(
        event.get("event") == "base_ref_changed"
        and (event_at := parse_ts(_event_timestamp(event))) is not None
        and event_at > terminal_cutoff
        for event in d_events
    ):
        hosted_base_ref = None
    hosted_workflow_revisions = REV.hosted_workflow_revisions(
        d_statuses,
        pr_head_sha,
        repo=repo,
        run_metadata=workflow_run_metadata or [],
        number=number,
        base_ref=hosted_base_ref,
        pr_created_at=pr.get("created_at"),
        cutoff=fmt_ts(terminal_cutoff) if terminal_cutoff is not None else None,
        endpoint_sha=statuses_head_sha,
    )
    verification_section["hosted_workflow_revision_evidence"] = {
        "trust": "platform_verified",
        "status": "present" if hosted_workflow_revisions else "unknown",
        "revisions": [
            {**revision, "repo": repo}
            for revision in hosted_workflow_revisions
        ],
    }

    # Strip internal-only check specs from serialized policy section after verification consumes them.
    policy_section.pop("_required_check_specs", None)

    # 8. Revisions join by reference.
    revisions_section = build_revisions(
        pr_head_sha,
        d_commits,
        d_events,
        review_summary["entries"],
        verification_section["refs"],
        claimed_revisions,
        evidence.get("mergeBaseSha"),
    )

    # 9. Merge section (uses consistent terminal view: atMerge -> atClose -> latest).
    view = (
        reconstruction.get("atMerge")
        if reconstruction.get("merged")
        else reconstruction.get("atClose") or reconstruction.get("latest")
    ) or {}
    post_terminal_events = (
        reconstruction.get("postMerge")
        if reconstruction.get("merged")
        else reconstruction.get("postClose")
    ) or []
    merge_section = {
        "merged": bool(reconstruction.get("merged")),
        "state": pr_section["state"],
        "merged_at": pr_section["merged_at"],
        "closed_at": pr_section["closed_at"],
        "merge_commit_sha": pr_section["merge_commit_sha"],
        "merge_base_sha": evidence.get("mergeBaseSha"),
        "merge_base_verified": bool(evidence.get("mergeBaseSha")),
        "approved_on_final_at_merge": view.get("approvedOnFinal") if reconstruction.get("merged") else None,
        "gate_status_at_merge": (view.get("gate") or {}).get("state") if view.get("gate") else UNKNOWN,
        "provenance_status_at_merge": (view.get("provenance") or {}).get("state") if view.get("provenance") else UNKNOWN,
        "post_merge_events_count": len(post_terminal_events),
    }

    # 10. Follow-up refs (4.4 deferred).
    follow_up_section = build_follow_up(repo, pr.get("body"), d_events)

    # 11. Timing decomposition & overhead (4.2).
    obs_dt = observed_at or parse_ts(collected_at) or datetime.now(timezone.utc)
    timing_section = compute_timing(
        pr,
        evidence,
        reconstruction,
        verification_section,
        verif_state,
        d_events,
        d_comments,
        d_reviews,
        d_checks,
        revisions_section,
        owner_logins=effective_owners,
        agent_spans=agent_spans,
        observed_at=obs_dt,
        review_bot=bot_login,
        timeline_available=timeline_available,
        issue_events_available=issue_events_available,
        comments_available=comments_available,
        reviews_available=reviews_available,
        check_runs_available=check_runs_available,
        statuses_available=statuses_available,
        checked_revisions=checked_revisions,
        missing_data=missing_data,
    )
    if not commits_available:
        missing_data.append({
            "section": "revisions",
            "field": "commits",
            "reason": "unavailable",
            "detail": None,
        })
    if not check_runs_available:
        missing_data.append({
            "section": "verification",
            "field": "check_runs",
            "reason": "unavailable",
            "detail": None,
        })
    if not statuses_available:
        missing_data.append({
            "section": "verification",
            "field": "commit_statuses",
            "reason": "unavailable",
            "detail": None,
        })
    if not timeline_available:
        missing_data.append({
            "section": "timing",
            "field": "timeline_events",
            "reason": "unavailable",
            "detail": None,
        })
    if not issue_events_available:
        missing_data.append({
            "section": "timing",
            "field": "issue_events",
            "reason": "unavailable",
            "detail": None,
        })
    if not reviews_available:
        missing_data.append({
            "section": "review_evidence",
            "field": "reviews",
            "reason": "unavailable",
            "detail": None,
        })
    if not comments_available:
        missing_data.append({
            "section": "review_evidence",
            "field": "comments",
            "reason": "unavailable",
            "detail": None,
        })

    # Deduplicate missing_data entries cleanly.
    uniq_missing: list[dict[str, Any]] = []
    seen_missing: set[tuple[Any, ...]] = set()
    for m in missing_data:
        mk = (m.get("section"), m.get("field"), m.get("reason"), m.get("detail"))
        if mk not in seen_missing:
            seen_missing.add(mk)
            uniq_missing.append(m)

    collected_iso = fmt_ts(parse_ts(collected_at) or obs_dt)
    record: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "record_kind": RECORD_KIND,
        "record_id": f"delivery:v1:{repo.lower()}#{number}",
        "collected_at": collected_iso,
        "repository": repository_section,
        "pr": pr_section,
        "revisions": revisions_section,
        "policy": policy_section,
        "authorship": authorship_section,
        "review_evidence": review_summary,
        "verification": verification_section,
        "merge": merge_section,
        "follow_up": follow_up_section,
        "cost": {
            "status": "deferred",
            "deferred_item": "4.3",
            "note": "Cost accounting deferred per mv2sa/.github#46 scope.",
        },
        "timing": timing_section,
        "deduplication": {
            "duplicate_reviews_removed": dup_reviews,
            "duplicate_comments_removed": dup_comments,
            "duplicate_statuses_removed": dup_statuses,
            "duplicate_check_runs_removed": dup_checks,
            "duplicate_commits_removed": dup_commits,
            "duplicate_events_removed": dup_events,
            "total_duplicates_removed": (
                dup_reviews + dup_comments + dup_statuses + dup_checks + dup_commits + dup_events
            ),
        },
        "missing_data": uniq_missing,
        "incomplete": bool(uniq_missing or timing_section["window"]["censored"]),
    }
    if include_collection_evidence:
        record["collection_evidence"] = collection_evidence(
            pr, d_events, review_comments, bot_login, timeline_available, comments_available
        )
        # Preserve evidence from repeated platform IDs before deduplicating baseline references.
        exchange_evidence, exchange_comments = evidence, review_comments
        if dup_reviews or dup_comments:
            exchange_comments = [
                _comment_with_edit_status(comment, comment_edit_statuses, comment_edit_statuses_available)
                for comment in comments if isinstance(comment, dict)
            ]
            exchange_evidence, _ = collect_review_evidence_from_payloads(
                repo, number, pr, reviews, exchange_comments, [], [], review_bot=bot_login,
            )
        projection = collect_exchange_inputs(
            exchange_evidence, exchange_comments, bot_login, compare_review_scope,
            reviews_available and comments_available and timeline_available and issue_events_available,
        )
        if not pr.get("merged_at"):
            # Merged follow-ups use immutable merge evidence and need no new revision witness.
            projection["revision_observed_at"] = collected_iso
        record["collection_evidence"]["review_exchange"] = projection
    record["source_watermark"] = list(_raw_source_watermark(record))
    record["record_digest"] = record_digest(record)
    return record


def collect_exchange_inputs(evidence, comments, bot_login, compare, available):
    exchange = _review_evidence_module("observation-review-evidence")
    integrity = _review_evidence_module("reviewer-integrity")
    comparisons = {}

    def verify_scope(row):
        if (compare is None or row.get("advisory") or row.get("benchmark") is not False
                or row.get("provenance") != "present" or row.get("mode") != "full"
                or row.get("kind") == "trust-boundary" or REV._is_incomplete_row(row)
                or not integrity["has_attested_scope"](row, ())):
            return False
        revision = row.get("baseSha"), row.get("head")
        if revision not in comparisons:
            try:
                comparisons[revision] = compare(evidence["repo"], *revision)
            except (subprocess.SubprocessError, OSError, ValueError):
                comparisons[revision] = None
        result = comparisons[revision]
        if result is None:
            return None  # The lookup supplied no comparison, rather than a negative scope result.
        return bool(result["paths"] and integrity["has_attested_scope"](row, result["paths"]))

    invalid_attempts = []
    _, attempts = integrity["_workflow_marker_evidence"](comments, bot_login, invalid_attempts=invalid_attempts)
    failures = [{"id": row["id"], "head": row["head"], "base": row["baseRef"],
                 "baseSha": row["baseSha"], "submitted": row["at"], "category": row["category"],
                 "benchmark": row["trigger"] == "benchmark", "claimDigest": row.get("claimDigest")}
                for row in attempts]
    return exchange["project"](
        dict(evidence, invalid=[*evidence.get("invalid", ()), *invalid_attempts]),
        failures, verify_scope, REV._positive_decision_route_valid,
        available and not evidence["unresolvedWrappers"], has_privacy_leak,
    )


@lru_cache(maxsize=2)
def _review_evidence_module(name):
    return runpy.run_path(str(Path(__file__).with_name(name + ".py")))


def _compare_review_scope(repo, base_sha, head_sha):
    integrity = _review_evidence_module("reviewer-integrity")
    return integrity["_compare_scope_paths"](
        repo, base_sha, head_sha, get_json=lambda path: _gh_api_json(path)[0],
    )


def collection_evidence(pr, events, comments, bot_login, timeline_available, comments_available):
    """Project source events to lifecycle facts and references, without retaining text or actors."""
    lifecycle = []
    supported = {"ready_for_review", "convert_to_draft", "converted_to_draft",
                 "closed", "reopened", "merged", "base_ref_changed", "head_ref_force_pushed"}
    for event in events:
        kind = event.get("event")
        if kind not in supported:
            continue
        head = event.get("commit_id")
        lifecycle.append({
            "kind": "convert_to_draft" if kind == "converted_to_draft" else kind,
            "id": event.get("id") if _is_int(event.get("id")) else None,
            "at": fmt_ts(parse_ts(_event_timestamp(event))),
            "head": head if kind == "head_ref_force_pushed" and isinstance(head, str) and SHA_RE.fullmatch(head) else None,
            "abandoned": kind == "closed" and event.get("state_reason") == "not_planned",
        })

    checkpoints = []
    benchmark_attempts = []
    trusted = _trusted_review_comment_publishers(bot_login)
    benchmark_trusted = trusted
    for comment in comments:
        if not isinstance(comment, dict):
            continue
        user = comment.get("user") if isinstance(comment.get("user"), dict) else {}
        login = user.get("login")
        if (
            isinstance(login, str)
            and login.lower() in benchmark_trusted
            and _is_int(comment.get("id"))
            and REV._comment_is_unedited(comment)
        ):
            body = comment.get("body")
            attempt = (
                re.search(r"<!-- pr-review-attempt (\{[^\n]*\}) -->\s*$", body)
                if isinstance(body, str) else None
            )
            if attempt:
                try:
                    payload = json.loads(attempt[1])
                except (json.JSONDecodeError, RecursionError):
                    payload = None
                if isinstance(payload, dict):
                    head = payload.get("head")
                    base_sha = payload.get("baseSha")
                    base_ref = payload.get("base")
                    try:
                        attempted_at = fmt_ts(parse_ts(comment.get("created_at")))
                    except (TypeError, ValueError):
                        attempted_at = None
                    if (
                        payload.get("trigger") == "benchmark"
                        and payload.get("outcome") == "failed"
                        and isinstance(head, str) and SHA_RE.fullmatch(head)
                        and isinstance(base_sha, str) and SHA_RE.fullmatch(base_sha)
                        and isinstance(base_ref, str) and base_ref
                        and attempted_at is not None
                    ):
                        benchmark_attempts.append({
                            "id": comment["id"],
                            "head": head,
                            "base_sha": base_sha,
                            "base_ref": base_ref,
                            "at": attempted_at,
                        })
        if not REV._comment_is_unedited(comment):
            continue
        status, marker, meta, body = _parse_trusted_review_comment_meta(comment, trusted)
        if (
            status != "ok"
            or marker != "meta"
            or meta is None
            or meta["verdict"] != "needs-changes"
            or meta.get("tradeoff") is not True
            or meta.get("kind") == "trust-boundary"
        ):
            continue
        provenance = REV._comment_provenance(body)
        path = REV.route(provenance, meta)
        provenance_trigger = (
            provenance.get("trigger")
            if path.get("status") == "present" and isinstance(provenance, dict)
            else None
        )
        checkpoint_row = dict(
            source="comment",
            actor="custom",
            head=meta.get("head"),
            base=meta.get("base"),
            baseSha=meta.get("baseSha"),
            provenance=path.get("status"),
            route=path,
        )
        if (
            meta.get("benchmark") is True
            or provenance_trigger == "benchmark"
            or path.get("status") != "present"
            or not REV._positive_decision_route_valid(checkpoint_row)
        ):
            continue
        # Only the trusted hosted marker and its matching checkpoint heading count.
        match = re.search(r"^#### Convergence checkpoint \(round ([0-9]{1,5}) of ([0-9]{1,5})\)\s*$", body, re.M)
        head = meta["head"]
        base, base_sha = meta.get("base"), meta.get("baseSha")
        if (match and int(match[1]) == meta.get("round") and 0 < int(match[2]) <= int(match[1])
                and SHA_RE.fullmatch(head) and _is_int(comment.get("id"))):
            checkpoints.append({
                "id": comment["id"], "head": head, "round": int(match[1]), "cap": int(match[2]),
                "at": fmt_ts(parse_ts(comment.get("created_at"))),
                "base_ref": base if isinstance(base, str) else None,
                "base_sha": base_sha if isinstance(base_sha, str) and SHA_RE.fullmatch(base_sha) else None,
            })
    return {
        "trust_contract_version": COLLECTION_EVIDENCE_TRUST_VERSION,
        "timeline_available": timeline_available,
        "comments_available": comments_available,
        "lifecycle": lifecycle,
        "checkpoints": checkpoints,
        "benchmark_attempts": benchmark_attempts,
        "abandoned": pr.get("state_reason") == "not_planned",
    }


# ---------------------------------------------------------------------------
# Cross-record ledger deduplication / monotonic merge (4.1)
# ---------------------------------------------------------------------------

def _raw_source_watermark(rec: dict[str, Any]) -> tuple[int, str, str, int, int, int, int, str]:
    pr = rec.get("pr") or {}
    state = str(pr.get("state") or UNKNOWN)
    rank = STATE_RANK.get(state, 0)
    terminal_at = str(pr.get("merged_at") or pr.get("closed_at") or "")
    updated_at = str(pr.get("updated_at") or "")
    rev_count = len(rec.get("revisions") or [])
    ev_count = len((rec.get("review_evidence") or {}).get("entries") or [])
    verif_count = len((rec.get("verification") or {}).get("refs") or [])
    fu = rec.get("follow_up") or {}
    fu_count = len(fu.get("linked_issues") or []) + len(fu.get("cross_references") or [])
    window = (rec.get("timing") or {}).get("window") or {}
    censored_end = str(window.get("end") or "") if window.get("censored") else ""
    return (rank, terminal_at, updated_at, rev_count, ev_count, verif_count, fu_count, censored_end)


def _watermark(rec: dict[str, Any]) -> tuple[int, str, str, int, int, int, int, str]:
    """Return the persisted source observation watermark (unaffected by unioned historical refs)."""
    sw = rec.get("source_watermark")
    if isinstance(sw, list) and len(sw) == 8:
        try:
            return (
                int(sw[0]),
                str(sw[1]),
                str(sw[2]),
                int(sw[3]),
                int(sw[4]),
                int(sw[5]),
                int(sw[6]),
                str(sw[7]),
            )
        except (TypeError, ValueError):
            pass
    return _raw_source_watermark(rec)


def _max_ts_str(*values: Any) -> str | None:
    present = [str(v) for v in values if isinstance(v, str) and v]
    return max(present) if present else None


def _merge_historical_refs(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    merged = json.loads(json.dumps(incoming))
    # Persist the maximum source watermark separately from unioned history so watermarks remain monotonic.
    merged["source_watermark"] = list(max(_watermark(existing), _watermark(incoming)))
    # Preserve earliest first_observed_at and latest last_observed_at across updates.
    first_candidates = [
        str(v) for v in (existing.get("first_observed_at"), existing.get("collected_at"), incoming.get("first_observed_at"), incoming.get("collected_at"))
        if isinstance(v, str) and v
    ]
    if first_candidates:
        merged["first_observed_at"] = min(first_candidates)
    merged["last_observed_at"] = _max_ts_str(
        existing.get("last_observed_at"),
        existing.get("collected_at"),
        incoming.get("last_observed_at"),
        incoming.get("collected_at"),
    )

    # Preserve previously observed revisions AND per-SHA historical review/verification refs across matching SHAs.
    existing_by_sha = {
        r["head_sha"]: r
        for r in (existing.get("revisions") or [])
        if isinstance(r, dict) and isinstance(r.get("head_sha"), str) and r["head_sha"]
    }
    merged_revs: list[dict[str, Any]] = []
    seen_shas: set[str] = set()
    for inc_r in merged.get("revisions") or []:
        if not isinstance(inc_r, dict) or not isinstance(inc_r.get("head_sha"), str):
            continue
        sha = inc_r["head_sha"]
        seen_shas.add(sha)
        ex_r = existing_by_sha.get(sha)
        if ex_r is not None:
            # Merge review_refs by stable (source, id), preserving historical entries absent in incoming.
            rev_ref_map: dict[tuple[Any, Any], dict[str, Any]] = {}
            for ref in ex_r.get("review_refs") or []:
                if isinstance(ref, dict):
                    rev_ref_map[(ref.get("source"), ref.get("id"))] = ref
            for ref in inc_r.get("review_refs") or []:
                if isinstance(ref, dict):
                    rev_ref_map[(ref.get("source"), ref.get("id"))] = ref
            inc_r["review_refs"] = sorted(
                rev_ref_map.values(),
                key=lambda x: (str(x.get("source") or ""), str(x.get("id") or "")),
            )
            # Merge verification_refs by stable (source, id), preserving historical entries absent in incoming.
            ver_ref_map: dict[tuple[Any, Any], dict[str, Any]] = {}
            for ref in ex_r.get("verification_refs") or []:
                if isinstance(ref, dict):
                    ver_ref_map[(ref.get("source"), ref.get("id"))] = ref
            for ref in inc_r.get("verification_refs") or []:
                if isinstance(ref, dict):
                    ver_ref_map[(ref.get("source"), ref.get("id"))] = ref
            inc_r["verification_refs"] = sorted(
                ver_ref_map.values(),
                key=lambda x: (str(x.get("source") or ""), str(x.get("id") or "")),
            )
            # Preserve earliest verified observation and non-unknown metadata when incoming lacks it.
            ex_ts, in_ts = parse_ts(ex_r.get("observed_at")), parse_ts(inc_r.get("observed_at"))
            if ex_ts is not None and (in_ts is None or ex_ts < in_ts):
                inc_r["observed_at"] = ex_r.get("observed_at")
                inc_r["observed_source"] = ex_r.get("observed_source", UNKNOWN)
            inc_r["push_count"] = max(int(ex_r.get("push_count") or 0), int(inc_r.get("push_count") or 0))
            if not inc_r.get("merge_base_sha") and ex_r.get("merge_base_sha"):
                inc_r["merge_base_sha"] = ex_r["merge_base_sha"]
            if not inc_r.get("claimed_merge_base_sha") and ex_r.get("claimed_merge_base_sha"):
                inc_r["claimed_merge_base_sha"] = ex_r["claimed_merge_base_sha"]
            if not inc_r.get("claimed_recorded_at") and ex_r.get("claimed_recorded_at"):
                inc_r["claimed_recorded_at"] = ex_r["claimed_recorded_at"]
            if inc_r.get("change_kind") in (None, UNKNOWN) and ex_r.get("change_kind") not in (None, UNKNOWN):
                inc_r["change_kind"] = ex_r["change_kind"]
            inc_r["provenance_claimed"] = bool(inc_r.get("provenance_claimed") or ex_r.get("provenance_claimed"))
        merged_revs.append(inc_r)

    for sha, ex_r in existing_by_sha.items():
        if sha not in seen_shas:
            merged_revs.append(dict(ex_r, is_final=False))

    if merged_revs:
        merged_revs.sort(key=lambda r: (1 if r.get("is_final") else 0, str(r.get("observed_at") or "9999"), str(r.get("head_sha") or "")))
        for idx, r in enumerate(merged_revs, start=1):
            r["index"] = idx
        merged["revisions"] = merged_revs

    # Union follow-up linked issues and cross-references.
    ex_fu = existing.get("follow_up") or {}
    in_fu = merged.get("follow_up") or {}
    if isinstance(ex_fu, dict) and isinstance(in_fu, dict):
        li_map = {
            (str(x.get("repo", "")).lower(), x.get("number"), x.get("relation")): x
            for x in list(ex_fu.get("linked_issues") or []) + list(in_fu.get("linked_issues") or [])
            if isinstance(x, dict)
        }
        xr_map = {
            (str(x.get("repo", "")).lower(), x.get("number"), x.get("kind")): x
            for x in list(ex_fu.get("cross_references") or []) + list(in_fu.get("cross_references") or [])
            if isinstance(x, dict)
        }
        in_fu["linked_issues"] = sorted(li_map.values(), key=lambda x: (str(x.get("repo", "")).lower(), x.get("number", 0), str(x.get("relation", ""))))
        in_fu["cross_references"] = sorted(xr_map.values(), key=lambda x: (str(x.get("repo", "")).lower(), x.get("number", 0), str(x.get("kind", ""))))
        merged["follow_up"] = in_fu

    merged["record_digest"] = record_digest(merged)
    return merged


def merge_records(
    existing_records: list[dict[str, Any]],
    incoming_records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Deduplicate and monotonically merge delivery baseline records by canonical record_id."""
    store: dict[str, dict[str, Any]] = {}
    stats = {"inserted": 0, "unchanged": 0, "updated": 0, "skipped_stale": 0, "conflicts": 0}
    conflicts: list[dict[str, Any]] = []

    def _upsert(rec: dict[str, Any], *, is_seed: bool) -> None:
        if not isinstance(rec, dict) or not isinstance(rec.get("record_id"), str):
            return
        rid = rec["record_id"].lower()
        rec_copy = json.loads(json.dumps(rec))
        rec_copy["source_watermark"] = list(_watermark(rec_copy))
        rec_copy["record_digest"] = record_digest(rec_copy)
        if rid not in store:
            rec_copy.setdefault("first_observed_at", rec_copy.get("collected_at"))
            rec_copy["last_observed_at"] = _max_ts_str(rec_copy.get("last_observed_at"), rec_copy.get("collected_at"))
            store[rid] = rec_copy
            if not is_seed:
                stats["inserted"] += 1
            return

        cur = store[rid]
        cur_digest = record_digest(cur)
        inc_digest = rec_copy["record_digest"]
        cur_wm = _watermark(cur)
        inc_wm = _watermark(rec_copy)
        if cur_digest == inc_digest:
            cur["last_observed_at"] = _max_ts_str(
                cur.get("last_observed_at"),
                rec_copy.get("last_observed_at"),
                rec_copy.get("collected_at"),
            )
            if inc_wm > cur_wm:
                cur["source_watermark"] = list(inc_wm)
            stats["unchanged"] += 1
            return

        # Idempotency check: if merging historical refs from cur into incoming reproduces cur identically, treat as unchanged
        # while preserving the higher source watermark so subsequent stale replays cannot overwrite newer observations.
        candidate = _merge_historical_refs(cur, rec_copy)
        if candidate["record_digest"] == cur_digest:
            cur["last_observed_at"] = candidate.get("last_observed_at")
            if inc_wm > cur_wm:
                cur["source_watermark"] = list(inc_wm)
            stats["unchanged"] += 1
            return

        if inc_wm > cur_wm:
            store[rid] = candidate
            stats["updated"] += 1
        elif inc_wm < cur_wm:
            stats["skipped_stale"] += 1
        else:
            stats["conflicts"] += 1
            conflicts.append({
                "record_id": rid,
                "existing_digest": cur_digest,
                "incoming_digest": inc_digest,
                "watermark": list(cur_wm),
                "reason": "divergent_content_at_identical_watermark",
            })

    for rec in existing_records:
        _upsert(rec, is_seed=True)
    for rec in incoming_records:
        _upsert(rec, is_seed=False)

    ordered = sorted(
        store.values(),
        key=lambda r: (
            str((r.get("repository") or {}).get("repo") or "").lower(),
            int((r.get("pr") or {}).get("number") or 0),
        ),
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "records": ordered,
        "stats": stats,
        "conflicts": conflicts,
    }


# ---------------------------------------------------------------------------
# Live GitHub API client & snapshot loader
# ---------------------------------------------------------------------------

def _validate_api_path(path: str) -> str:
    if not isinstance(path, str) or not SAFE_API_PATH_RE.fullmatch(path) or ".." in path.split("/"):
        raise ValueError("Unsafe GitHub API endpoint path")
    return path


def _gh_api_json(path: str, *, paginate: bool = False) -> tuple[Any, dict[str, Any] | None]:
    try:
        safe_path = _validate_api_path(path)
    except ValueError as exc:
        return None, {"reason": "api_error", "detail": sanitize_detail(str(exc))}
    if paginate:
        cmd = ["gh", "api", "--method", "GET", "--paginate", "--slurp", "--", safe_path]
    else:
        cmd = ["gh", "api", "--method", "GET", "--", safe_path]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=30)
    except subprocess.TimeoutExpired:
        return None, {"reason": "api_timeout", "detail": "gh api request timed out"}
    except OSError as exc:
        return None, {"reason": "gh_exec_error", "detail": sanitize_detail(str(exc))}
    if proc.returncode != 0:
        detail = sanitize_detail(proc.stderr or proc.stdout)
        reason = "not_found" if "404" in (detail or "") else "forbidden" if "403" in (detail or "") else "api_error"
        return None, {"reason": reason, "detail": detail}
    try:
        data = json.loads(proc.stdout)
    except ValueError as exc:
        return None, {"reason": "invalid_json", "detail": sanitize_detail(str(exc))}
    if paginate and isinstance(data, list):
        flat: list[Any] = []
        for page in data:
            if isinstance(page, list):
                flat.extend(page)
            elif isinstance(page, dict):
                flat.append(page)
        return flat, None
    return data, None


def _gh_check_runs(repo: str, sha: str) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    if not isinstance(sha, str) or not SHA_RE.fullmatch(sha):
        return None, {"reason": "invalid_sha", "detail": "Expected 40-hex commit SHA"}
    pages_data, err = _gh_api_json(f"repos/{repo}/commits/{sha}/check-runs?filter=all&per_page=100", paginate=True)
    if err is not None:
        return None, err
    runs: list[dict[str, Any]] = []
    for page in pages_data or []:
        if isinstance(page, dict):
            for cr in page.get("check_runs") or []:
                if isinstance(cr, dict):
                    runs.append(cr)
    return runs, None


def collect_pr_live(
    repo: str,
    number: int,
    *,
    inventory: dict[str, Any] | None = None,
    review_bot: str | None = None,
    central_reviewer: dict[str, Any] | None = None,
    owner_logins: set[str] | None = None,
    agent_spans: list[dict[str, Any]] | None = None,
    include_prior_checks: bool = True,
    include_collection_evidence: bool = False,
    observed_at: datetime | None = None,
) -> dict[str, Any]:
    repo = validate_repo_slug(repo)
    endpoint_errors: list[dict[str, Any]] = []
    if include_collection_evidence and observed_at is None:
        # Evidence fetched on this pass cannot certify a cutoff after the read began.
        observed_at = datetime.now(timezone.utc)

    pr, err = _gh_api_json(f"repos/{repo}/pulls/{number}")
    if err is not None or not isinstance(pr, dict):
        raise RuntimeError(f"Failed to fetch {repo}#{number}: {(err or {}).get('detail') or 'unknown error'}")

    repo_meta, err = _gh_api_json(f"repos/{repo}")
    if err is not None:
        endpoint_errors.append({"section": "repository", "field": "repo_metadata", **err})
        repo_meta = None

    reviews, rev_err = _gh_api_json(f"repos/{repo}/pulls/{number}/reviews?per_page=100", paginate=True)
    reviews_available = rev_err is None
    if rev_err is not None:
        endpoint_errors.append({"section": "review_evidence", "field": "reviews", **rev_err})
        reviews = []

    comments, com_err = _gh_api_json(f"repos/{repo}/issues/{number}/comments?per_page=100", paginate=True)
    comments_available = com_err is None
    if com_err is not None:
        endpoint_errors.append({"section": "review_evidence", "field": "comments", **com_err})
        comments = []
    comment_edit_statuses: dict[str, str | None] | None = None
    comment_edit_statuses_available = False
    if comments_available:
        try:
            comment_edit_statuses = REV._comment_edit_statuses(repo, number)
            comment_edit_statuses_available = True
        except (subprocess.CalledProcessError, OSError, ValueError, TypeError) as error:
            endpoint_errors.append({
                "section": "review_evidence",
                "field": "comment_edit_statuses",
                "reason": "unavailable",
                "detail": sanitize_detail(str(error)),
            })

    issue_events, iev_err = _gh_api_json(f"repos/{repo}/issues/{number}/events?per_page=100", paginate=True)
    issue_events_available = iev_err is None
    if iev_err is not None:
        endpoint_errors.append({"section": "timing", "field": "issue_events", **iev_err})
        issue_events = []

    timeline_events, tl_err = _gh_api_json(f"repos/{repo}/issues/{number}/timeline?per_page=100", paginate=True)
    timeline_available = tl_err is None
    if tl_err is not None:
        endpoint_errors.append({"section": "timing", "field": "timeline_events", **tl_err})
        timeline_events = []

    commits, cm_err = _gh_api_json(f"repos/{repo}/pulls/{number}/commits?per_page=100", paginate=True)
    commits_available = cm_err is None
    if cm_err is not None:
        endpoint_errors.append({"section": "revisions", "field": "commits", **cm_err})
        commits = []

    head_sha = (pr.get("head") or {}).get("sha")
    statuses: list[dict[str, Any]] = []
    statuses_available = False
    statuses_head_sha: str | None = None
    if isinstance(head_sha, str) and SHA_RE.fullmatch(head_sha):
        st_data, st_err = _gh_api_json(f"repos/{repo}/commits/{head_sha}/statuses?per_page=100", paginate=True)
        if st_err is not None:
            endpoint_errors.append({"section": "verification", "field": "commit_statuses", **st_err})
        else:
            statuses = [dict(status) for status in (st_data or []) if isinstance(status, dict)]
            statuses_head_sha = head_sha
            statuses_available = True

    workflow_run_metadata: list[dict[str, Any]] = []
    if statuses_available and statuses_head_sha:
        candidate_statuses = REV.bind_statuses_to_head(statuses, statuses_head_sha, head_sha)
        terminal_run_cutoff = parse_ts(pr.get("merged_at")) or parse_ts(pr.get("closed_at"))
        workflow_run_ids = REV.hosted_workflow_run_ids(
            candidate_statuses,
            head_sha,
            repo,
            number=number,
            base_ref=(pr.get("base") or {}).get("ref"),
            pr_created_at=pr.get("created_at"),
            cutoff=fmt_ts(terminal_run_cutoff) if terminal_run_cutoff is not None else None,
        )
        if len(workflow_run_ids) > PROVENANCE_RUN_LOOKUP_CAP:
            endpoint_errors.append({
                "section": "verification",
                "field": "hosted_workflow_runs",
                "reason": "run_metadata_truncated",
                "detail": f"fetched={PROVENANCE_RUN_LOOKUP_CAP} total_candidates={len(workflow_run_ids)}",
            })
        for run_id in workflow_run_ids[:PROVENANCE_RUN_LOOKUP_CAP]:
            run_data, run_err = _gh_api_json(f"repos/{repo}/actions/runs/{run_id}")
            if run_err is not None or not isinstance(run_data, dict):
                endpoint_errors.append({
                    "section": "verification",
                    "field": f"hosted_workflow_run:{run_id}",
                    **(run_err or {"reason": "invalid_json"}),
                })
            else:
                workflow_run_metadata.append(run_data)

    resolved_central = central_reviewer
    if resolved_central is None:
        resolved_central = REV.resolve_review_bot(repo, review_bot)
    bot_login = _resolve_bot_login(review_bot, resolved_central)
    trusted_bots = _trusted_review_comment_publishers(bot_login)

    # Collect check runs for the final head and (optionally) up to PRIOR_CHECKS_CAP prior revision heads,
    # discovering prior SHAs from the exact same canonical revision sources used in the join.
    shas_for_checks: list[str] = []
    if isinstance(head_sha, str) and SHA_RE.fullmatch(head_sha):
        shas_for_checks.append(head_sha)
    extra_shas: list[str] = []

    def _add_extra_sha(candidate: Any) -> None:
        if isinstance(candidate, str) and SHA_RE.fullmatch(candidate) and candidate not in shas_for_checks and candidate not in extra_shas:
            extra_shas.append(candidate)

    for cm in commits or []:
        _add_extra_sha(cm.get("sha"))
    for rev in reviews or []:
        _add_extra_sha(rev.get("commit_id"))
    for c in comments or []:
        if not isinstance(c, dict):
            continue
        annotated_comment = _comment_with_edit_status(
            c, comment_edit_statuses, comment_edit_statuses_available
        )
        if not REV._comment_is_unedited(annotated_comment):
            continue
        status, _marker_kind, meta, _body = _parse_trusted_review_comment_meta(
            annotated_comment, trusted_bots
        )
        if status == "ok" and meta is not None:
            _add_extra_sha(meta.get("head"))
    for ev in list(issue_events or []) + list(timeline_events or []):
        if ev.get("event") in ("committed", "head_ref_force_pushed"):
            _add_extra_sha(ev.get("sha") or ev.get("commit_id") or ev.get("after"))

    if include_prior_checks:
        if len(extra_shas) > PRIOR_CHECKS_CAP:
            endpoint_errors.append({
                "section": "verification",
                "field": "prior_check_runs",
                "reason": "prior_revisions_truncated",
                "detail": f"fetched={PRIOR_CHECKS_CAP} total_prior={len(extra_shas)}",
            })
        shas_for_checks.extend(extra_shas[:PRIOR_CHECKS_CAP])
    elif extra_shas:
        endpoint_errors.append({
            "section": "verification",
            "field": "prior_check_runs",
            "reason": "disabled_by_flag",
            "detail": f"skipped_prior={len(extra_shas)}",
        })

    all_check_runs: list[dict[str, Any]] = []
    check_runs_available = False
    checked_revisions: set[str] = set()
    for sha in shas_for_checks:
        cr_data, cr_err = _gh_check_runs(repo, sha)
        if cr_err is not None:
            field_name = "check_runs" if sha == head_sha else f"check_runs:{sha[:7]}"
            endpoint_errors.append({"section": "verification", "field": field_name, **cr_err})
        else:
            all_check_runs.extend(cr_data or [])
            checked_revisions.add(sha)
            if sha == head_sha:
                check_runs_available = True

    merge_commit_obj: dict[str, Any] | None = None
    msha = pr.get("merge_commit_sha")
    if pr.get("merged_at") and isinstance(msha, str) and SHA_RE.fullmatch(msha):
        mc_data, mc_err = _gh_api_json(f"repos/{repo}/commits/{msha}")
        if mc_err is None and isinstance(mc_data, dict):
            merge_commit_obj = mc_data
        else:
            endpoint_errors.append({
                "section": "merge", "field": "merge_commit",
                **(mc_err or {"reason": "invalid_json"}),
            })

    return build_delivery_record(
        repo,
        number,
        pr=pr,
        reviews=reviews or [],
        comments=comments or [],
        statuses=statuses,
        statuses_head_sha=statuses_head_sha,
        workflow_run_metadata=workflow_run_metadata,
        issue_events=issue_events or [],
        timeline_events=timeline_events or [],
        check_runs=all_check_runs,
        commits=commits or [],
        repo_meta=repo_meta,
        merge_commit_obj=merge_commit_obj,
        inventory=inventory,
        central_reviewer=resolved_central,
        review_bot=review_bot,
        comment_edit_statuses=comment_edit_statuses,
        comment_edit_statuses_available=comment_edit_statuses_available,
        owner_logins=owner_logins,
        agent_spans=agent_spans,
        endpoint_errors=endpoint_errors,
        reviews_available=reviews_available,
        comments_available=comments_available,
        issue_events_available=issue_events_available,
        timeline_available=timeline_available,
        commits_available=commits_available,
        check_runs_available=check_runs_available,
        statuses_available=statuses_available,
        checked_revisions=checked_revisions,
        include_collection_evidence=include_collection_evidence,
        compare_review_scope=_compare_review_scope if include_collection_evidence else None,
        observed_at=observed_at,
    )


def build_from_snapshot(
    snapshot: dict[str, Any],
    *,
    inventory: dict[str, Any] | None = None,
    agent_spans: list[dict[str, Any]] | None = None,
    review_bot: str | None = None,
    owner_logins: set[str] | None = None,
) -> dict[str, Any]:
    """Build a delivery record completely offline from a sanitized API snapshot bundle."""
    if not isinstance(snapshot, dict):
        raise ValueError("Snapshot must be a JSON object")
    repo = snapshot.get("repo")
    number = snapshot.get("number")
    if not isinstance(repo, str) or not _is_int(number) or number < 1:
        raise ValueError("Snapshot must provide string 'repo' and positive integer 'number'")
    pr_obj = snapshot.get("pr")
    if not isinstance(pr_obj, dict):
        raise ValueError("Snapshot must provide a 'pr' object")
    inv = inventory if inventory is not None else snapshot.get("inventory")
    spans = agent_spans if agent_spans is not None else snapshot.get("agent_spans")
    owners = owner_logins
    if owners is None and isinstance(snapshot.get("owner_logins"), list):
        owners = {str(o) for o in snapshot["owner_logins"] if o}

    def _avail(flag_key: str, data_key: str) -> bool:
        if flag_key in snapshot:
            return bool(snapshot[flag_key])
        # Distinguish explicit empty collections ([]) from omitted or null values (unavailable).
        return data_key in snapshot and isinstance(snapshot[data_key], list)

    raw_checked = snapshot.get("checked_revisions")
    checked_revs = {str(s) for s in raw_checked if isinstance(s, str)} if isinstance(raw_checked, list) else None
    raw_comment_edit_statuses = snapshot.get("comment_edit_statuses")
    comment_edit_statuses = (
        raw_comment_edit_statuses if isinstance(raw_comment_edit_statuses, dict) else None
    )
    comment_edit_statuses_available = (
        snapshot.get("comment_edit_statuses_available") is True
        and comment_edit_statuses is not None
    )

    return build_delivery_record(
        repo,
        number,
        pr=pr_obj,
        reviews=snapshot.get("reviews") if isinstance(snapshot.get("reviews"), list) else [],
        comments=snapshot.get("comments") if isinstance(snapshot.get("comments"), list) else [],
        statuses=snapshot.get("statuses") if isinstance(snapshot.get("statuses"), list) else [],
        statuses_head_sha=snapshot.get("statuses_head_sha") if isinstance(snapshot.get("statuses_head_sha"), str) else None,
        workflow_run_metadata=snapshot.get("workflow_run_metadata")
        if isinstance(snapshot.get("workflow_run_metadata"), list) else [],
        issue_events=snapshot.get("issue_events") if isinstance(snapshot.get("issue_events"), list) else [],
        timeline_events=snapshot.get("timeline_events") if isinstance(snapshot.get("timeline_events"), list) else [],
        check_runs=snapshot.get("check_runs") if isinstance(snapshot.get("check_runs"), list) else [],
        commits=snapshot.get("commits") if isinstance(snapshot.get("commits"), list) else [],
        repo_meta=snapshot.get("repo_meta") if isinstance(snapshot.get("repo_meta"), dict) else None,
        merge_commit_obj=snapshot.get("merge_commit") if isinstance(snapshot.get("merge_commit"), dict) else None,
        merge_base_sha=snapshot.get("merge_base_sha") if isinstance(snapshot.get("merge_base_sha"), str) else None,
        inventory=inv,
        central_reviewer=snapshot.get("central_reviewer") if isinstance(snapshot.get("central_reviewer"), dict) else None,
        review_bot=review_bot or (snapshot.get("review_bot") if isinstance(snapshot.get("review_bot"), str) else None),
        comment_edit_statuses=comment_edit_statuses,
        comment_edit_statuses_available=comment_edit_statuses_available,
        owner_logins=owners,
        agent_spans=spans,
        collected_at=snapshot.get("collected_at") if isinstance(snapshot.get("collected_at"), str) else None,
        observed_at=parse_ts(snapshot.get("observed_at")),
        endpoint_errors=snapshot.get("endpoint_errors") if isinstance(snapshot.get("endpoint_errors"), list) else [],
        reviews_available=_avail("reviews_available", "reviews"),
        comments_available=_avail("comments_available", "comments"),
        issue_events_available=_avail("issue_events_available", "issue_events"),
        timeline_available=_avail("timeline_available", "timeline_events"),
        commits_available=_avail("commits_available", "commits"),
        check_runs_available=_avail("check_runs_available", "check_runs"),
        statuses_available=_avail("statuses_available", "statuses"),
        checked_revisions=checked_revs,
    )


def list_pr_numbers(repo: str, limit: int, state: str = "merged") -> list[int]:
    api_state = "closed" if state == "merged" else state
    listing, err = _gh_api_json(f"repos/{repo}/pulls?state={api_state}&per_page=100", paginate=True)
    if err is not None or not isinstance(listing, list):
        raise RuntimeError(f"Failed to list PRs for {repo}: {(err or {}).get('detail') or 'unknown error'}")
    items = [p for p in listing if isinstance(p, dict)]
    if state == "merged":
        items = [p for p in items if p.get("merged_at")]
        items.sort(key=lambda p: (str(p.get("merged_at") or ""), int(p.get("number") or 0)), reverse=True)
    else:
        items.sort(key=lambda p: (str(p.get("updated_at") or ""), int(p.get("number") or 0)), reverse=True)
    return [int(p["number"]) for p in items[:limit]]


# ---------------------------------------------------------------------------
# Rendering & ledger I/O
# ---------------------------------------------------------------------------

def _fmt_dur(seconds: int | float | None) -> str:
    if seconds is None:
        return "unknown"
    total = int(round(float(seconds)))
    if total < 60:
        return f"{total}s"
    mins, secs = divmod(total, 60)
    if mins < 60:
        return f"{mins}m {secs}s"
    hours, mins = divmod(mins, 60)
    return f"{hours}h {mins}m {secs}s"


def format_markdown(records: list[dict[str, Any]]) -> str:
    lines = [
        "# Delivery Baseline Report (`v1`)",
        "",
        "| PR | State | Revisions | Reviews | Elapsed | Active Agent | CI Wait | Review Wait | Correction | Owner Wait | Merge Wait | Unknown | Owner Interrupts | Incomplete |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for r in records:
        pr = r["pr"]
        repo = r["repository"]["repo"]
        timing = r["timing"]
        part = timing["timeline_partition"]
        oi = timing["owner_interruptions"]
        row = [
            f"`{repo}#{pr['number']}`",
            str(pr["state"]),
            str(len(r["revisions"])),
            str(len(r["review_evidence"]["entries"])),
            _fmt_dur(timing["window"]["total_pr_elapsed_seconds"]),
            _fmt_dur(part["active_agent_work"]["seconds"]),
            _fmt_dur(part["ci_wait"]["seconds"]),
            _fmt_dur(part["review_wait"]["seconds"]),
            _fmt_dur(part["correction_wait"]["seconds"]),
            _fmt_dur(part["owner_wait"]["seconds"]),
            _fmt_dur(part["merge_wait"]["seconds"]),
            _fmt_dur(part["unknown"]["seconds"]),
            str(oi["mid_flight_count"]) if oi["mid_flight_count"] is not None else "unknown",
            "yes" if r["incomplete"] else "no",
        ]
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines) + "\n"


def _read_safe_input_text(raw_path: str) -> str:
    """Resolve and validate a CLI input file path within the working directory or system temp dir."""
    if not isinstance(raw_path, str) or not raw_path or "\x00" in raw_path:
        raise ValueError("Invalid input file path")
    resolved = os.path.realpath(raw_path)
    allowed_roots = (
        os.path.realpath(os.getcwd()),
        os.path.realpath(tempfile.gettempdir()),
    )
    if not any(
        resolved == root or resolved.startswith(root + os.sep)
        for root in allowed_roots
    ):
        raise ValueError("Input file path must reside within the working directory or temporary directory")
    if not os.path.isfile(resolved):
        raise ValueError("Input file does not exist or is not a regular file")
    if os.path.getsize(resolved) > MAX_INPUT_FILE_BYTES:
        raise ValueError("Input file exceeds maximum allowed size")
    with open(resolved, "r", encoding="utf-8") as fh:
        return fh.read()


def _load_json_or_jsonl(raw_path: str) -> list[dict[str, Any]]:
    raw = _read_safe_input_text(raw_path).strip()
    if not raw:
        return []
    if raw.startswith("{") or raw.startswith("["):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, list):
            return [x for x in parsed if isinstance(x, dict)]
        if isinstance(parsed, dict) and isinstance(parsed.get("records"), list):
            return [x for x in parsed["records"] if isinstance(x, dict)]
        if isinstance(parsed, dict):
            return [parsed]
    records: list[dict[str, Any]] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        item = json.loads(line)
        if isinstance(item, dict):
            records.append(item)
    return records


def _spans_for_pr(raw_spans: Any, repo: str, number: int, *, batch_mode: bool) -> list[dict[str, Any]] | None:
    if raw_spans is None:
        return None
    if isinstance(raw_spans, list):
        if batch_mode:
            raise ValueError("Batch mode (--limit) requires --agent-spans to be a JSON object keyed by '<owner>/<repo>#<number>'")
        return raw_spans
    if isinstance(raw_spans, dict):
        key_full = f"{repo.lower()}#{number}"
        key_num = str(number)
        for k, v in raw_spans.items():
            if isinstance(k, str) and k.lower() in (key_full, key_num):
                return v if isinstance(v, list) else None
        return None
    raise ValueError("--agent-spans JSON must be an array (single PR) or object keyed by '<owner>/<repo>#<number>'")


def _emit_merged_result(merged: dict[str, Any], fmt: str) -> int:
    conflicts = merged.get("conflicts") or []
    if fmt == "jsonl":
        sys.stdout.write("\n".join(json.dumps(r, sort_keys=True) for r in merged["records"]) + ("\n" if merged["records"] else ""))
    elif fmt == "markdown":
        sys.stdout.write(format_markdown(merged["records"]))
    else:
        sys.stdout.write(json.dumps(merged, indent=2, sort_keys=True) + "\n")
    if conflicts:
        ids = ", ".join(str(c.get("record_id") or UNKNOWN) for c in conflicts)
        sys.stderr.write(f"ERROR: {len(conflicts)} merge conflict(s) detected: {sanitize_detail(ids)}\n")
        if fmt in ("jsonl", "markdown"):
            return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", nargs="?", help="Repository slug (<owner>/<repo>)")
    parser.add_argument("number", type=int, nargs="?", help="Pull request number (omit when using --limit)")
    parser.add_argument("--limit", type=int, default=None, help="Collect latest N pull requests from repo")
    parser.add_argument("--state", choices=("merged", "closed", "all"), default="merged", help="PR state filter for --limit")
    parser.add_argument("--inventory", default=None, help="Path to inventory-rules.py JSON output to join by reference")
    parser.add_argument("--agent-spans", default=None, help="Path to JSON array (single PR) or PR-keyed map ({'owner/repo#N': [...]}) of automatic agent spans")
    parser.add_argument("--review-bot", default=None, help="Optional central GitHub App bot login (e.g. spell-decomposer[bot])")
    parser.add_argument("--owner", action="append", default=[], help="Owner/maintainer login(s) for interruption detection (defaults to repo owner)")
    parser.add_argument("--no-prior-checks", action="store_true", help="Skip fetching check runs for prior revisions in live mode")
    parser.add_argument("--stdin-snapshot", action="store_true", help="Read offline raw API snapshot JSON from stdin")
    parser.add_argument("--merge-ledger", default=None, help="Existing JSON/JSONL ledger file to merge/deduplicate with collected records")
    parser.add_argument("--dedupe", default=None, help="Offline dedupe/merge mode: existing JSON/JSONL ledger file")
    parser.add_argument("--incoming", default=None, help="Offline dedupe/merge mode: incoming JSON/JSONL records file")
    parser.add_argument("--format", choices=("json", "jsonl", "markdown"), default="json", help="Output format")
    args = parser.parse_args(argv)

    for owner in args.owner:
        if not OWNER_RE.fullmatch(owner):
            parser.error(f"Invalid --owner '{owner}'")

    try:
        inventory = json.loads(_read_safe_input_text(args.inventory)) if args.inventory else None
        raw_agent_spans = json.loads(_read_safe_input_text(args.agent_spans)) if args.agent_spans else None
    except (ValueError, OSError) as exc:
        sys.stderr.write(f"ERROR: {sanitize_detail(str(exc))}\n")
        return 1
    owners = set(args.owner) if args.owner else None

    if args.dedupe:
        if not args.incoming:
            parser.error("--dedupe requires --incoming")
        try:
            existing = _load_json_or_jsonl(args.dedupe)
            incoming = _load_json_or_jsonl(args.incoming)
        except (ValueError, OSError) as exc:
            sys.stderr.write(f"ERROR: {sanitize_detail(str(exc))}\n")
            return 1
        merged = merge_records(existing, incoming)
        return _emit_merged_result(merged, args.format)

    records: list[dict[str, Any]] = []
    single_mode = False

    if args.stdin_snapshot:
        try:
            snapshot = json.loads(sys.stdin.read())
            if not isinstance(snapshot, dict) or not isinstance(snapshot.get("repo"), str) or not _is_int(snapshot.get("number")) or snapshot["number"] < 1:
                raise ValueError("Snapshot must be a JSON object with string 'repo', positive integer 'number', and 'pr' object")
            scoped_spans = _spans_for_pr(raw_agent_spans, snapshot["repo"], snapshot["number"], batch_mode=False)
            records = [
                build_from_snapshot(
                    snapshot,
                    inventory=inventory,
                    agent_spans=scoped_spans,
                    review_bot=args.review_bot,
                    owner_logins=owners,
                )
            ]
        except (ValueError, TypeError) as exc:
            sys.stderr.write(f"ERROR: {sanitize_detail(str(exc))}\n")
            return 1
        single_mode = True
    else:
        if not args.repo:
            parser.error("Provide <owner>/<repo>, --stdin-snapshot, or --dedupe")
        try:
            validate_repo_slug(args.repo)
        except ValueError as exc:
            parser.error(str(exc))
        if (args.number is not None) == (args.limit is not None):
            parser.error("Provide either a positive PR number or --limit N (not both)")
        if args.number is not None and args.number < 1:
            parser.error("PR number must be >= 1")
        if args.limit is not None and args.limit < 1:
            parser.error("--limit must be >= 1")
        if args.limit is not None and isinstance(raw_agent_spans, list):
            parser.error("Batch mode (--limit) requires --agent-spans to be a JSON object keyed by '<owner>/<repo>#<number>'")

        central = REV.resolve_review_bot(args.repo, args.review_bot)
        if args.number is not None:
            single_mode = True
            try:
                scoped_spans = _spans_for_pr(raw_agent_spans, args.repo, args.number, batch_mode=False)
            except ValueError as exc:
                parser.error(str(exc))
            records = [
                collect_pr_live(
                    args.repo,
                    args.number,
                    inventory=inventory,
                    review_bot=central["login"],
                    central_reviewer=central,
                    owner_logins=owners,
                    agent_spans=scoped_spans,
                    include_prior_checks=not args.no_prior_checks,
                )
            ]
        else:
            numbers = list_pr_numbers(args.repo, args.limit, state=args.state)
            for num in numbers:
                scoped_spans = _spans_for_pr(raw_agent_spans, args.repo, num, batch_mode=True)
                records.append(
                    collect_pr_live(
                        args.repo,
                        num,
                        inventory=inventory,
                        review_bot=central["login"],
                        central_reviewer=central,
                        owner_logins=owners,
                        agent_spans=scoped_spans,
                        include_prior_checks=not args.no_prior_checks,
                    )
                )

    if args.merge_ledger:
        try:
            existing = _load_json_or_jsonl(args.merge_ledger)
        except (ValueError, OSError) as exc:
            sys.stderr.write(f"ERROR: {sanitize_detail(str(exc))}\n")
            return 1
        merged = merge_records(existing, records)
        return _emit_merged_result(merged, args.format)

    if args.format == "markdown":
        sys.stdout.write(format_markdown(records))
    elif args.format == "jsonl":
        sys.stdout.write("\n".join(json.dumps(r, sort_keys=True) for r in records) + ("\n" if records else ""))
    elif single_mode:
        sys.stdout.write(json.dumps(records[0], indent=2, sort_keys=True) + "\n")
    else:
        sys.stdout.write(json.dumps({"schema_version": SCHEMA_VERSION, "records": records}, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
