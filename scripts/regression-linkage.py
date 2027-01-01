#!/usr/bin/env python3
"""7/30/90-day post-merge regression linkage engine (item 4.4).

Links merged pull requests to post-merge reverts, regression fixes, reopened
issues, and known deployment failures over exact 7, 30, and 90 UTC day windows.

Strictly separates:
  - confidence tiers: confirmed, probable, and uncertain links
  - window states: mature_complete, immature_open, incomplete, not_applicable_unmerged
  - privacy boundaries: inspects commit/PR/incident metadata only in memory and
    emits strictly structural references, reason codes, and SHA-256 digests.

Supports offline sanitized snapshots (--snapshot), strictly read-only live
GitHub API collection (--live), and observation-protocol.py follow_up_escapes
export (--format observation-escapes).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from typing import Any, Callable
from urllib.parse import quote


SCHEMA_VERSION = 1
RECORD_KIND = "regression_linkage"
UNKNOWN = "unknown"
HORIZONS_DAYS = (7, 30, 90)
MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_TEXT_SCAN_LEN = 32768

REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:/@+#\[\]-]{1,128}$")

# Linear-time privacy leak scanner (no overlapping backtracking quantifiers).
PRIVACY_LEAK_RE = re.compile(
    r"(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"(?:^|[^A-Za-z0-9_-])sk-[A-Za-z0-9_-]{16,}|"
    r"\bAKIA[0-9A-Z]{16}\b|"
    r"(?:^|[^A-Za-z0-9])(?:/home/|/Users/|/var/tmp/|/tmp/|[A-Za-z]:\\)|"
    r"\b(?:ses|msg)_[A-Za-z0-9]{8,}\b|"
    r"(?i:\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,})|"
    r"(?i:\b(?:api[_-]?key|secret|password|passwd|auth[_-]?token)\s*[:=]\s*\S+))"
)

# Linear-time, bounded regexes for revert & regression signal detection.
REVERT_COMMIT_SHA_RE = re.compile(r"(?i)\bthis reverts commit\s+([0-9a-f]{7,40})\b")
REVERT_PR_REF_RE = re.compile(
    r"(?i)\breverts\s+(?:(?P<repo>[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+))?#(?P<num>[1-9][0-9]{0,9})\b"
)
REVERT_TITLE_RE = re.compile(r"(?i)^\s*revert\b")
STRONG_CAUSAL_WITH_TARGET_RE = re.compile(
    r"(?i)\b(?:"
    r"regression\s+(?:from|in|after|caused\s+by|introduced\s+by|introduced\s+in)|"
    r"regressed\s+(?:in|by|after)|"
    r"broken\s+(?:by|in)|"
    r"broke\s+(?:in|after)|"
    r"bug\s+introduced\s+(?:by|in)|"
    r"hotfix\s+for"
    r")\s+(?:pr\s+)?(?:(?P<repo>[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+)?#(?P<num>[1-9][0-9]{0,9})\b|(?P<sha>[0-9a-f]{7,40})\b)"
)
GENERIC_CAUSAL_WITH_TARGET_RE = re.compile(
    r"(?i)\b(?:caused\s+by|introduced\s+(?:by|in))\s+(?:pr\s+)?(?:(?P<repo>[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+)?#(?P<num>[1-9][0-9]{0,9})\b|(?P<sha>[0-9a-f]{7,40})\b)"
)
CAUSAL_GENERAL_RE = re.compile(
    r"(?i)\b(?:fixes?\s+(?:a\s+|the\s+)?regression\b|regression\s+(?:fix|introduced|caused)|regressed\b|broken\s+by\b)"
)
ANY_PR_REF_RE = re.compile(
    r"(?i)(?:(?P<repo>[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+))?#(?P<num>[1-9][0-9]{0,9})\b"
)
CLAUSE_SPLIT_RE = re.compile(r"(?:[\r\n;!?]+|\.(?:\s+|$))")
GITHUB_PR_URL_RE = re.compile(
    r"(?i)https?://github\.com/([A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+)/pull/([1-9][0-9]{0,9})(?:[/?#][^\s)]*)?"
)
FIX_TITLE_RE = re.compile(r"(?i)^\s*(?:fix|bugfix|hotfix)(?:\([^)]{1,40}\))?!?:\s")
FIX_BODY_RE = re.compile(r"(?i)\b(?:bug\s*fix|hotfix|fixes?\s+(?:the\s+|a\s+)?(?:bug|crash|failure|error|issue|regression))\b")
NEUTRAL_ONLY_REF_RE = re.compile(
    r"(?i)\b(?:part\s+of|builds?\s+on|parent:|see\s+also|related\s+to|refactors?|inspired\s+by|supersedes?)\b"
)
FOLLOW_UP_FIX_RE = re.compile(r"(?i)\bfollow[- ]?up\s+(?:fix|patch|repair)\b")
NEGATION_PREFIX_RE = re.compile(
    r"(?i)\b(?:not|never|no|neither|nor|wasn['’]t|isn['’]t|aren['’]t|doesn['’]t|didn['’]t|won['’]t|cannot|can['’]t|without)\b"
)
CLAUSE_DEFECT_RE = re.compile(
    r"(?i)\b(?:fix(?:es|ed|ing)?|bugfix|hotfix|repair(?:s|ed)?|patch(?:es|ed)?|crash(?:es)?|bug|defect|error|failure|regression|regressed|broke|broken)\b"
)

# Separate regression labels from independent fix/bug labels so `regression` alone never satisfies both predicates.
REGRESSION_LABELS = frozenset({"regression", "type:regression"})
FIX_LABELS = frozenset({"bug", "type:bug", "hotfix"})
CLOSING_RELATIONS = frozenset({"fixes", "closes", "resolves"})
NON_CODE_OVERLAP_BASENAMES = frozenset({
    "changelog.md",
    "readme.md",
    "contributing.md",
    "package-lock.json",
    "uv.lock",
    "poetry.lock",
    "pnpm-lock.yaml",
    "yarn.lock",
})
FAILED_DEPLOY_STATES = frozenset({"failure", "error"})
FAILED_CHECK_CONCLUSIONS = frozenset({"failure", "timed_out", "startup_failure", "action_required"})
CONFIRMED_INCIDENT_STATUSES = frozenset({"confirmed", "verified", "resolved", "mitigated", "open", "investigating"})
UNCERTAIN_INCIDENT_STATUSES = frozenset({"uncertain", "suspected", "unverified"})
DISMISSED_INCIDENT_STATUSES = frozenset({"rejected", "dismissed", "false_positive", "invalid", "cancelled"})
REQUIRED_SOURCE_KEYS = ("commits", "pull_requests", "issue_timelines", "deployments")
CONF_RANK = {"confirmed": 3, "probable": 2, "uncertain": 1}
DEFAULT_MAX_PAGES = 10
API_TIMEOUT_SECONDS = 30
API_PATH_RE = re.compile(
    r"^repos/[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+/"
    r"(?:commits(?:/[0-9a-f]{40}(?:/(?:check-runs|pulls))?)?|pulls(?:/[1-9][0-9]{0,9}/files)?|"
    r"issues/[1-9][0-9]{0,9}/events|deployments(?:/[1-9][0-9]{0,12}/statuses)?)"
    r"(?:\?[A-Za-z0-9_=&%.:+-]+)?$"
)
DEPLOY_CHECK_NAME_RE = re.compile(
    r"(?i)(?:\bdeploy(?:ment|ing|ed)?\b|\brollout\b|\bpromote\b|"
    r"\brelease\b(?!.*\b(?:notes?|draft|check|lint|changelog)\b)|"
    r"\bpublish\b(?!.*\b(?:test|coverage|report|results?|sarif|artifact|docs?|storybook)\b))"
)


class LinkageError(RuntimeError):
    """Fail-closed machine-readable error safe to report on stderr."""

    def __init__(self, code: str, message: str | None = None) -> None:
        super().__init__(message or code)
        self.code = code


# ---------------------------------------------------------------------------
# Basic validation, timestamps, safe digests, and bounded file reading
# ---------------------------------------------------------------------------

def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def validate_repo_slug(repo: Any) -> str:
    if not isinstance(repo, str) or not REPO_SLUG_RE.fullmatch(repo):
        raise LinkageError("invalid_repo_slug", "Repository slug must match owner/repo")
    return repo


def parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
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
    dt_utc = dt.astimezone(timezone.utc)
    if dt_utc.microsecond:
        return dt_utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def has_privacy_leak(text: Any) -> bool:
    return isinstance(text, str) and bool(PRIVACY_LEAK_RE.search(text))


def _canonical_digest12(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def _evidence_digest(payload: dict[str, Any]) -> str:
    return f"sha256:{_canonical_digest12(payload)}"


def _bounded_text(val: Any, trunc_gaps: list[str] | None = None, label: str = "text") -> str:
    if not isinstance(val, str):
        return ""
    if len(val) > MAX_TEXT_SCAN_LEN:
        if trunc_gaps is not None:
            trunc_gaps.append(f"text_truncated:{_safe_token(label)}")
        return val[:MAX_TEXT_SCAN_LEN]
    return val


def _safe_token(val: Any, default: str = UNKNOWN) -> str:
    if isinstance(val, str):
        s = val.strip()
        if s and SAFE_TOKEN_RE.fullmatch(s) and not has_privacy_leak(s):
            return s
    return default


def _assert_no_privacy_leak(value: Any, path: str = "root") -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            if has_privacy_leak(k):
                raise LinkageError("privacy_leak_blocked", f"Blocked sensitive key at {path}")
            _assert_no_privacy_leak(v, f"{path}.{k}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _assert_no_privacy_leak(item, f"{path}[{idx}]")
    elif isinstance(value, str):
        if has_privacy_leak(value):
            raise LinkageError("privacy_leak_blocked", f"Blocked sensitive string at {path}")


def _validate_contained_file_path(path: Path) -> str:
    """Validate path containment within working directory or system temp dir and reject symlinks."""
    raw = str(path)
    if not raw or "\x00" in raw or not path.name or path.name in (".", "..") or "/" in path.name or "\\" in path.name:
        raise LinkageError("invalid_input_path", "Input path must name a regular file")
    abs_raw = os.path.abspath(raw)
    abs_parent = os.path.dirname(abs_raw)
    if os.path.islink(abs_parent):
        raise LinkageError("input_directory_unavailable", "Parent directory is a symlink")
    if os.path.islink(abs_raw):
        raise LinkageError("input_file_unavailable", "Input file is a symlink")
    allowed_roots = (
        os.path.realpath(os.getcwd()),
        os.path.realpath(tempfile.gettempdir()),
    )
    resolved_parent = os.path.realpath(abs_parent)
    resolved_file = os.path.realpath(abs_raw)
    if not any(resolved_parent == root or resolved_parent.startswith(root + os.sep) for root in allowed_roots):
        raise LinkageError("input_path_outside_allowed_roots", "Input file must reside within cwd or temp dir")
    if not any(resolved_file == root or resolved_file.startswith(root + os.sep) for root in allowed_roots):
        raise LinkageError("input_path_outside_allowed_roots", "Input file must reside within cwd or temp dir")
    return resolved_file


def read_json_or_jsonl(path: Path, *, max_bytes: int = MAX_INPUT_BYTES) -> Any:
    resolved_file = _validate_contained_file_path(path)
    try:
        fd = os.open(resolved_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise LinkageError("input_file_unavailable", "Input file missing, unreadable, or symlinked") from exc
    with os.fdopen(fd, "rb") as fh:
        info = os.fstat(fh.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise LinkageError("input_not_regular_file", "Input must be a regular file")
        if info.st_size > max_bytes:
            raise LinkageError("input_file_too_large", "Input file exceeds byte limit")
        raw = fh.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise LinkageError("input_file_too_large", "Input file exceeds byte limit")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise LinkageError("invalid_utf8", "Input file is not valid UTF-8") from exc

    stripped = text.strip()
    if not stripped:
        raise LinkageError("empty_input_file", "Input file is empty")
    try:
        return json.loads(stripped)
    except (json.JSONDecodeError, RecursionError):
        pass
    rows: list[Any] = []
    for idx, line in enumerate(stripped.splitlines(), start=1):
        ls = line.strip()
        if not ls:
            continue
        try:
            rows.append(json.loads(ls))
        except (json.JSONDecodeError, RecursionError) as exc:
            raise LinkageError("invalid_json", f"Malformed JSONL at line {idx}") from exc
    if not rows:
        raise LinkageError("empty_input_file", "Input file contains no JSON records")
    return rows


# ---------------------------------------------------------------------------
# Reference, causal-binding & file-overlap helpers
# ---------------------------------------------------------------------------

def _sha_matches(candidate: str, target: str | None) -> bool:
    if not target or not isinstance(candidate, str):
        return False
    c = candidate.strip().lower()
    t = target.strip().lower()
    if len(c) < 7 or not re.fullmatch(r"[0-9a-f]{7,40}", c):
        return False
    return t.startswith(c)


def _sha_matches_any(candidate: str, targets: set[str]) -> bool:
    return any(_sha_matches(candidate, t) for t in targets)


def _normalize_pr_urls(text: str) -> str:
    """Normalize full GitHub PR URLs to `owner/repo#N` so all revert/causal matchers handle them uniformly."""
    if not text or "github.com/" not in text.lower():
        return text
    return GITHUB_PR_URL_RE.sub(r"\1#\2", text)


def _has_explicit_revert_pr_ref(text: str, repo: str, pr_number: int) -> bool:
    norm = _normalize_pr_urls(text)
    for m in REVERT_PR_REF_RE.finditer(norm):
        if _is_negated_in_clause(norm, m.start()):
            continue
        ref_repo = m.group("repo")
        if int(m.group("num")) == pr_number and (ref_repo is None or ref_repo.lower() == repo.lower()):
            return True
    return False


def _has_explicit_revert_sha(text: str, target_shas: set[str]) -> bool:
    if not target_shas:
        return False
    return any(
        _sha_matches_any(m.group(1), target_shas)
        for m in REVERT_COMMIT_SHA_RE.finditer(text)
        if not _is_negated_in_clause(text, m.start())
    )


def _text_mentions_pr(text: str, repo: str, number: int, target_shas: set[str]) -> tuple[bool, bool]:
    """Return (explicit_ref_found, neutral_only_context), restricting neutral checks to the current clause."""
    if not text:
        return False, False
    norm = _normalize_pr_urls(text)
    repo_esc = re.escape(repo)
    pr_pat = re.compile(
        rf"(?i)(?:(?<![A-Za-z0-9_.-]/)(?<![A-Za-z0-9_.-])#{number}\b|"
        rf"\b{repo_esc}#{number}\b)"
    )
    matches = list(pr_pat.finditer(norm))
    sha_hit = False
    for sha in target_shas:
        if len(sha) == 40:
            short12 = sha[:12].lower()
            if re.search(rf"(?i)\b{re.escape(short12)}[0-9a-f]{{0,28}}\b", norm):
                sha_hit = True
                break
    if not matches and not sha_hit:
        return False, False
    if sha_hit:
        return True, False
    non_neutral = False
    for m in matches:
        # Restrict neutral-context detection strictly to the current sentence/clause!
        clause_start = 0
        for sep in CLAUSE_SPLIT_RE.finditer(norm, 0, m.start()):
            clause_start = sep.end()
        ctx_start = max(clause_start, m.start() - 40)
        prefix = norm[ctx_start:m.start()]
        if not NEUTRAL_ONLY_REF_RE.search(prefix):
            non_neutral = True
            break
    return True, (not non_neutral)


def _causal_match_targets(
    match: re.Match[str],
    repo: str,
    pr_number: int,
    target_shas: set[str],
) -> tuple[bool, bool]:
    """Return (matches_target, matches_other)."""
    num_s = match.group("num")
    sha_s = match.group("sha")
    ref_repo = match.group("repo")
    if num_s is not None:
        if int(num_s) == pr_number and (ref_repo is None or ref_repo.lower() == repo.lower()):
            return True, False
        return False, True
    if sha_s is not None:
        if _sha_matches_any(sha_s, target_shas):
            return True, False
        return False, True
    return False, False


def _is_negated_in_clause(text: str, match_start: int) -> bool:
    """Return True if the match is negated earlier in the same sentence/clause."""
    clause_start = 0
    for sep in CLAUSE_SPLIT_RE.finditer(text, 0, match_start):
        clause_start = sep.end()
    prefix = text[clause_start:match_start]
    # Check negation inside the same clause before the causal/revert phrase (up to 64 chars).
    tail = prefix[max(0, len(prefix) - 64):]
    return bool(NEGATION_PREFIX_RE.search(tail))


def _has_negated_target_attribution(
    text: str,
    repo: str,
    pr_number: int,
    target_shas: set[str],
) -> bool:
    """Return True when a clause explicitly denies regression/causality against target PR/SHA."""
    if not text:
        return False
    norm = _normalize_pr_urls(text)
    for pat in (STRONG_CAUSAL_WITH_TARGET_RE, GENERIC_CAUSAL_WITH_TARGET_RE):
        for m in pat.finditer(norm):
            hit_t, _hit_o = _causal_match_targets(m, repo, pr_number, target_shas)
            if hit_t and _is_negated_in_clause(norm, m.start()):
                return True
    for clause in CLAUSE_SPLIT_RE.split(norm):
        gm = CAUSAL_GENERAL_RE.search(clause)
        if gm and _is_negated_in_clause(clause, gm.start()):
            mentions, neutral_only = _text_mentions_pr(clause, repo, pr_number, target_shas)
            if mentions and not neutral_only:
                return True
    return False


def _clause_around(text: str, start: int, end: int) -> str:
    c_start = 0
    for sep in CLAUSE_SPLIT_RE.finditer(text, 0, start):
        c_start = sep.end()
    sep_after = CLAUSE_SPLIT_RE.search(text, end)
    c_end = sep_after.start() if sep_after else len(text)
    return text[c_start:c_end]


def _has_bound_causal_regression(
    text: str,
    repo: str,
    pr_number: int,
    target_shas: set[str],
    *,
    has_corrective_signal: bool = False,
) -> bool:
    """Return True only when a non-negated defect/regression causal statement binds to the target PR/SHA.

    Generic phrases (`introduced in #N`, `caused by #N`) require defect/corrective evidence
    bound to the SAME clause as the target reference (not an unrelated PR title).
    """
    if not text:
        return False
    norm = _normalize_pr_urls(text)
    for m in STRONG_CAUSAL_WITH_TARGET_RE.finditer(norm):
        if _is_negated_in_clause(norm, m.start()):
            continue
        hit_target, _hit_other = _causal_match_targets(m, repo, pr_number, target_shas)
        if hit_target:
            return True

    if has_corrective_signal:
        for m in GENERIC_CAUSAL_WITH_TARGET_RE.finditer(norm):
            if _is_negated_in_clause(norm, m.start()):
                continue
            hit_target, _hit_other = _causal_match_targets(m, repo, pr_number, target_shas)
            if not hit_target:
                continue
            clause = _clause_around(norm, m.start(), m.end())
            if CLAUSE_DEFECT_RE.search(clause):
                return True

    # General causal phrase in the SAME sentence/clause as a non-neutral target reference,
    # provided that clause is not negated and does NOT attribute causality to another PR/SHA.
    for clause in CLAUSE_SPLIT_RE.split(norm):
        if not clause.strip():
            continue
        gm = CAUSAL_GENERAL_RE.search(clause)
        if not gm or _is_negated_in_clause(clause, gm.start()):
            continue
        other_causal = False
        for pat in (STRONG_CAUSAL_WITH_TARGET_RE, GENERIC_CAUSAL_WITH_TARGET_RE):
            for cm in pat.finditer(clause):
                if _is_negated_in_clause(clause, cm.start()):
                    continue
                _t, o = _causal_match_targets(cm, repo, pr_number, target_shas)
                if o:
                    other_causal = True
        if other_causal:
            continue
        mentions, neutral_only = _text_mentions_pr(clause, repo, pr_number, target_shas)
        if mentions and not neutral_only:
            other_refs = [
                int(am.group("num"))
                for am in ANY_PR_REF_RE.finditer(clause)
                if int(am.group("num")) != pr_number
            ]
            if not other_refs:
                return True
    return False


def _has_contradictory_causal_attribution(
    text: str,
    repo: str,
    pr_number: int,
    target_shas: set[str],
    *,
    has_corrective_signal: bool = False,
) -> bool:
    """Return True when text explicitly attributes the regression to ANOTHER PR/SHA and NOT target."""
    if not text:
        return False
    norm = _normalize_pr_urls(text)
    if _has_bound_causal_regression(norm, repo, pr_number, target_shas, has_corrective_signal=has_corrective_signal):
        return False
    for m in STRONG_CAUSAL_WITH_TARGET_RE.finditer(norm):
        if _is_negated_in_clause(norm, m.start()):
            continue
        _t, o = _causal_match_targets(m, repo, pr_number, target_shas)
        if o:
            return True
    if has_corrective_signal:
        for m in GENERIC_CAUSAL_WITH_TARGET_RE.finditer(norm):
            if _is_negated_in_clause(norm, m.start()):
                continue
            _t, o = _causal_match_targets(m, repo, pr_number, target_shas)
            if o and CLAUSE_DEFECT_RE.search(_clause_around(norm, m.start(), m.end())):
                return True
    return False


def _normalize_code_files(paths: Any) -> set[str]:
    if not isinstance(paths, list):
        return set()
    out: set[str] = set()
    for p in paths:
        if not isinstance(p, str):
            continue
        norm = p.strip().replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        if not norm or norm.startswith("/") or ".." in norm.split("/"):
            continue
        if Path(norm).name.lower() in NON_CODE_OVERLAP_BASENAMES:
            continue
        out.add(norm)
    return out


def _horizons_for_event(merged_dt: datetime, event_dt: datetime) -> list[str]:
    delta = event_dt - merged_dt
    out: list[str] = []
    for days in HORIZONS_DAYS:
        if timedelta(0) < delta <= timedelta(days=days):
            out.append(f"d{days}")
    return out


def _days_since_merge(merged_dt: datetime, event_dt: datetime) -> float:
    return round((event_dt - merged_dt).total_seconds() / 86400.0, 4)


def _merge_source_refs(a: list[dict[str, Any]], b: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    for ref in list(a) + list(b):
        if isinstance(ref, dict):
            key = json.dumps(ref, sort_keys=True, separators=(",", ":"))
            seen[key] = ref
    return [seen[k] for k in sorted(seen)]


# ---------------------------------------------------------------------------
# Snapshot normalization (strictly validates payloads & truncation flags)
# ---------------------------------------------------------------------------

def normalize_repo_snapshot(snapshot: Any, repo: str) -> tuple[dict[str, Any] | None, list[str]]:
    """Extract and validate one repository's post-merge follow-up snapshot."""
    if snapshot is None:
        return None, [f"{k}:unavailable" for k in REQUIRED_SOURCE_KEYS]
    if not isinstance(snapshot, dict):
        raise LinkageError("invalid_snapshot", "Follow-up snapshot must be a JSON object")
    if snapshot.get("schema_version") not in (None, 1):
        raise LinkageError("unsupported_snapshot_schema", "Snapshot schema_version must be 1")

    repo_data: Any = None
    if isinstance(snapshot.get("repositories"), dict):
        for k, v in snapshot["repositories"].items():
            if isinstance(k, str) and k.lower() == repo.lower():
                repo_data = v
                break
    elif isinstance(snapshot.get("repo"), str) and snapshot["repo"].lower() == repo.lower():
        repo_data = snapshot

    if repo_data is None:
        return None, [f"{k}:unavailable" for k in REQUIRED_SOURCE_KEYS]
    if not isinstance(repo_data, dict):
        raise LinkageError("invalid_snapshot", "Repository snapshot entry must be an object")

    avail_raw = repo_data.get("sources_available")
    trunc_raw = repo_data.get("truncated")
    if avail_raw is not None and not isinstance(avail_raw, dict):
        raise LinkageError("invalid_snapshot", "sources_available must be an object")
    if trunc_raw is not None and not isinstance(trunc_raw, dict):
        raise LinkageError("invalid_snapshot", "truncated must be an object")

    avail = avail_raw if isinstance(avail_raw, dict) else {}
    trunc = trunc_raw if isinstance(trunc_raw, dict) else {}

    expected_types: dict[str, type] = {
        "commits": list,
        "pull_requests": list,
        "issue_timelines": dict,
        "deployments": list,
    }
    missing: list[str] = []
    for key in REQUIRED_SOURCE_KEYS:
        val = repo_data.get(key)
        exp_t = expected_types[key]
        if val is not None and not isinstance(val, exp_t):
            raise LinkageError("invalid_snapshot", f"snapshot.{key} must be a {exp_t.__name__}")
        if isinstance(val, list) and any(not isinstance(item, dict) for item in val):
            raise LinkageError("invalid_snapshot", f"snapshot.{key} entries must be JSON objects")
        if isinstance(val, dict):
            for tk, tv in val.items():
                if not isinstance(tv, dict):
                    raise LinkageError("invalid_snapshot", f"snapshot.{key}[{tk}] must be an object")
                evs = tv.get("events")
                if evs is not None and (not isinstance(evs, list) or any(not isinstance(e, dict) for e in evs)):
                    raise LinkageError("invalid_snapshot", f"snapshot.{key}[{tk}].events must be a list of objects")
        if avail.get(key) is not True:
            missing.append(f"{key}:unavailable")
        elif val is None:
            # Declared available but payload omitted/null -> explicit gap, never treated as empty!
            missing.append(f"{key}:missing_payload")
        elif trunc.get(key) is True:
            missing.append(f"{key}:truncated")

    for opt_list_key in ("deploy_check_runs", "incidents"):
        val = repo_data.get(opt_list_key)
        if val is not None:
            if not isinstance(val, list) or any(not isinstance(item, dict) for item in val):
                raise LinkageError("invalid_snapshot", f"snapshot.{opt_list_key} must be a list of objects")
        # Optional feeds stay optional when undeclared, but explicit unavailability/truncation is an incomplete source!
        if opt_list_key in avail:
            if avail.get(opt_list_key) is not True:
                missing.append(f"{opt_list_key}:unavailable")
            elif val is None:
                missing.append(f"{opt_list_key}:missing_payload")
        if trunc.get(opt_list_key) is True:
            missing.append(f"{opt_list_key}:truncated")

    return repo_data, missing


# ---------------------------------------------------------------------------
# Signal linkers (evaluate all PR & commit evidence before deduplication)
# ---------------------------------------------------------------------------

def _evaluate_revert_and_fix_candidates(
    *,
    repo: str,
    pr_number: int,
    base_ref: str | None,
    merge_sha: str | None,
    target_shas: set[str],
    target_files: set[str],
    merged_dt: datetime,
    cutoff_dt: datetime,
    commits: list[dict[str, Any]],
    pull_requests: list[dict[str, Any]],
    trunc_gaps: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Evaluate both PR and commit evidence for reverts and regression fixes, then deduplicate
    correlated PR+commit pairs keeping the strongest supported classification and merged refs."""
    pr_by_merge_sha: dict[str, tuple[int, datetime | None]] = {}
    for p in pull_requests:
        if not isinstance(p, dict) or not _is_int(p.get("number")) or not isinstance(p.get("merge_commit_sha"), str):
            continue
        if base_ref and p.get("base_ref") and str(p["base_ref"]) != base_ref:
            continue
        msha = p["merge_commit_sha"].lower()
        if SHA_RE.fullmatch(msha):
            is_m = bool(p.get("merged")) or str(p.get("state") or "").lower() == "merged"
            pr_by_merge_sha[msha] = (int(p["number"]), parse_ts(p.get("merged_at")) if is_m else None)

    # Entity key -> best candidate link (correlated across PR and its merge commit).
    by_entity: dict[str, dict[str, Any]] = {}

    def _submit_candidate(entity_key: str, cand: dict[str, Any]) -> None:
        prev = by_entity.get(entity_key)
        if prev is None:
            by_entity[entity_key] = cand
            return
        # Prefer higher confidence; on confidence tie, revert outranks regression_fix; then earliest occurred_at.
        cls_rank = {"revert": 2, "regression_fix": 1}
        cand_key = (CONF_RANK[cand["confidence"]], cls_rank[cand["signal_class"]], -(parse_ts(cand["occurred_at"]).timestamp() if parse_ts(cand["occurred_at"]) else 0.0))
        prev_key = (CONF_RANK[prev["confidence"]], cls_rank[prev["signal_class"]], -(parse_ts(prev["occurred_at"]).timestamp() if parse_ts(prev["occurred_at"]) else 0.0))
        merged_refs = _merge_source_refs(prev["source_refs"], cand["source_refs"])
        winner = dict(cand) if cand_key > prev_key else dict(prev)
        winner["source_refs"] = merged_refs
        # Ensure canonical link_id matches winning signal_class + entity_key.
        winner["link_id"] = f"{winner['signal_class']}:{entity_key}"
        by_entity[entity_key] = winner

    # 1. Evaluate all post-merge PRs for BOTH revert and regression_fix.
    for p in pull_requests:
        if not isinstance(p, dict):
            continue
        pnum = p.get("number")
        if not _is_int(pnum) or pnum < 1 or pnum == pr_number:
            continue
        if base_ref and p.get("base_ref") and str(p["base_ref"]) != base_ref:
            continue
        pr_state = str(p.get("state") or "").lower()
        is_merged = bool(p.get("merged")) or pr_state == "merged"
        # Closed, unmerged proposals are abandoned and must not be classified as open revert/fix signals.
        if not is_merged and pr_state == "closed":
            continue
        ev_dt = parse_ts(p.get("merged_at")) if is_merged else parse_ts(p.get("created_at"))
        if ev_dt is None:
            if trunc_gaps is not None:
                trunc_gaps.append("pull_requests:undated_entry")
            continue
        if not (merged_dt < ev_dt <= cutoff_dt):
            continue
        horizons = _horizons_for_event(merged_dt, ev_dt)
        if not horizons:
            continue

        entity_key = f"pr:{repo.lower()}#{pnum}"
        p_msha_raw = p.get("merge_commit_sha")
        p_msha = p_msha_raw.lower() if isinstance(p_msha_raw, str) and SHA_RE.fullmatch(p_msha_raw.lower()) else None
        source_refs: list[dict[str, Any]] = [{"kind": "pull_request", "repo": repo, "number": pnum}]
        if p_msha:
            source_refs.append({"kind": "commit", "repo": repo, "sha": p_msha})

        title = _bounded_text(p.get("title"), trunc_gaps, f"pr:{pnum}:title")
        body = _bounded_text(p.get("body"), trunc_gaps, f"pr:{pnum}:body")
        combined = f"{title}\n{body}"
        labels = {str(lbl).strip().lower() for lbl in (p.get("labels") or []) if isinstance(lbl, str)}
        xref_hit = pr_number in {x for x in (p.get("cross_referenced_prs") or []) if _is_int(x)}
        text_ref, neutral_only = _text_mentions_pr(combined, repo, pr_number, target_shas)
        explicit_ref = text_ref or xref_hit
        p_files = _normalize_code_files(p.get("files"))
        overlap_files = sorted(target_files & p_files) if (target_files and p_files) else []
        overlap_ratio = (len(overlap_files) / len(target_files)) if target_files else 0.0

        # 1a. Revert PR evaluation
        explicit_revert_pr = (p.get("reverts_pr") == pr_number) or _has_explicit_revert_pr_ref(combined, repo, pr_number)
        explicit_revert_sha = _has_explicit_revert_sha(combined, target_shas)
        has_revert_title = bool(REVERT_TITLE_RE.match(title))

        rev_conf: str | None = None
        rev_reason = ""
        rev_unc: str | None = None
        if explicit_revert_pr or explicit_revert_sha:
            rev_conf = "confirmed" if is_merged else "probable"
            rev_reason = "merged_revert_pr" if is_merged else "open_revert_pr"
        elif has_revert_title and text_ref and not neutral_only:
            rev_conf = "probable" if is_merged else "uncertain"
            rev_reason = "revert_title_with_pr_ref"
            if rev_conf == "uncertain":
                rev_unc = "unmerged_revert_without_explicit_sha_or_reverts_keyword"
        elif has_revert_title and not text_ref and overlap_ratio >= 0.5:
            rev_conf = "uncertain"
            rev_reason = "revert_title_file_overlap_only"
            rev_unc = "no_explicit_pr_or_commit_reference"

        if rev_conf is not None:
            _submit_candidate(entity_key, {
                "link_id": f"revert:{entity_key}",
                "signal_class": "revert",
                "confidence": rev_conf,
                "occurred_at": fmt_ts(ev_dt),
                "days_since_merge": _days_since_merge(merged_dt, ev_dt),
                "horizons": horizons,
                "reason": rev_reason,
                "uncertainty_reason": rev_unc,
                "source_refs": list(source_refs),
                "evidence_digest": _evidence_digest({"class": "revert", "pr": pnum, "merge_sha": p_msha, "reason": rev_reason}),
            })

        # 1b. Regression fix PR evaluation (generic `introduced in/by` requires independent fix evidence!)
        has_reg_label = bool(labels & REGRESSION_LABELS)
        has_indep_fix = bool(FIX_TITLE_RE.match(title) or FIX_BODY_RE.search(body) or (labels & FIX_LABELS))
        has_bound_causal = _has_bound_causal_regression(
            combined, repo, pr_number, target_shas, has_corrective_signal=has_indep_fix
        )
        contradicted = _has_contradictory_causal_attribution(
            combined, repo, pr_number, target_shas, has_corrective_signal=has_indep_fix
        )
        negated_target = (not has_bound_causal) and _has_negated_target_attribution(
            combined, repo, pr_number, target_shas
        )
        has_followup_fix = bool(FOLLOW_UP_FIX_RE.search(combined))

        fix_conf: str | None = None
        fix_reason = ""
        fix_unc: str | None = None
        if contradicted or negated_target:
            fix_conf = None
        elif has_bound_causal or (explicit_ref and not neutral_only and has_reg_label and has_indep_fix):
            fix_conf = "confirmed" if is_merged else "probable"
            fix_reason = "merged_causal_regression_fix_pr" if is_merged else "open_causal_regression_fix_pr"
        elif explicit_ref and not neutral_only and has_indep_fix and overlap_files:
            fix_conf = "probable" if is_merged else "uncertain"
            fix_reason = "fix_pr_with_ref_and_file_overlap"
            if fix_conf == "uncertain":
                fix_unc = "unmerged_fix_pr_without_causal_regression_statement"
        elif explicit_ref and not neutral_only and (has_followup_fix or has_indep_fix):
            fix_conf = "uncertain"
            fix_reason = "fix_pr_with_ref_no_causal_or_file_overlap"
            fix_unc = "no_causal_regression_statement_or_overlapping_code_files"
        elif (not explicit_ref) and has_reg_label and overlap_files and is_merged:
            fix_conf = "uncertain"
            fix_reason = "regression_labeled_pr_overlapping_files_without_ref"
            fix_unc = "no_explicit_pr_or_commit_reference"

        if fix_conf is not None:
            _submit_candidate(entity_key, {
                "link_id": f"regression_fix:{entity_key}",
                "signal_class": "regression_fix",
                "confidence": fix_conf,
                "occurred_at": fmt_ts(ev_dt),
                "days_since_merge": _days_since_merge(merged_dt, ev_dt),
                "horizons": horizons,
                "reason": fix_reason,
                "uncertainty_reason": fix_unc,
                "overlapping_file_count": len(overlap_files),
                "source_refs": list(source_refs),
                "evidence_digest": _evidence_digest({"class": "regression_fix", "pr": pnum, "reason": fix_reason, "overlap": len(overlap_files)}),
            })

    # 2. Evaluate ALL default-branch post-merge commits (correlating with owning PR when merge_commit_sha matches).
    for c in commits:
        if not isinstance(c, dict):
            continue
        csha_raw = c.get("sha")
        if not isinstance(csha_raw, str) or not SHA_RE.fullmatch(csha_raw.lower()):
            continue
        csha = csha_raw.lower()
        if csha in target_shas:
            continue
        if base_ref and c.get("branch") and str(c["branch"]) != base_ref:
            continue
        owner_info = pr_by_merge_sha.get(csha)
        owner_pnum = owner_info[0] if owner_info is not None else None
        owner_merged_dt = owner_info[1] if owner_info is not None else None
        if owner_pnum is None and _is_int(c.get("owning_pr_number")):
            owner_pnum = int(c["owning_pr_number"])
            owner_merged_dt = parse_ts(c.get("delivered_at")) or parse_ts(c.get("committed_at"))
        if owner_pnum == pr_number:
            continue
        # For commits correlated to a merged PR, use the PR's merge delivery timestamp for horizon assignment!
        ev_dt = owner_merged_dt if owner_merged_dt is not None else parse_ts(c.get("committed_at"))
        if ev_dt is None:
            if trunc_gaps is not None:
                trunc_gaps.append("commits:undated_entry")
            continue
        if not (merged_dt < ev_dt <= cutoff_dt):
            continue
        horizons = _horizons_for_event(merged_dt, ev_dt)
        if not horizons:
            continue

        entity_key = f"pr:{repo.lower()}#{owner_pnum}" if owner_pnum is not None else f"commit:{repo.lower()}@{csha[:12]}"
        source_refs = [{"kind": "commit", "repo": repo, "sha": csha}]
        if owner_pnum is not None:
            source_refs.append({"kind": "pull_request", "repo": repo, "number": owner_pnum})

        subject = _bounded_text(c.get("subject"), trunc_gaps, f"commit:{csha[:12]}:subject")
        body = _bounded_text(c.get("body"), trunc_gaps, f"commit:{csha[:12]}:body")
        combined = f"{subject}\n{body}"

        # 2a. Commit revert evaluation (supports BOTH `This reverts commit <sha>` AND `Reverts #N`!)
        reverts_merge = bool(merge_sha) and any(_sha_matches(m.group(1), merge_sha) for m in REVERT_COMMIT_SHA_RE.finditer(combined))
        reverts_any_target_sha = (not reverts_merge) and _has_explicit_revert_sha(combined, target_shas)
        reverts_pr_ref = _has_explicit_revert_pr_ref(combined, repo, pr_number)
        has_revert_subj = bool(REVERT_TITLE_RE.match(subject))
        text_ref, neutral_only = _text_mentions_pr(combined, repo, pr_number, target_shas)

        c_rev_conf: str | None = None
        c_rev_reason = ""
        if reverts_merge:
            c_rev_conf = "confirmed"
            c_rev_reason = "commit_reverts_merge_sha"
        elif reverts_any_target_sha:
            c_rev_conf = "confirmed"
            c_rev_reason = "commit_reverts_pr_commit_sha"
        elif reverts_pr_ref:
            c_rev_conf = "confirmed"
            c_rev_reason = "commit_explicit_reverts_pr"
        elif has_revert_subj and text_ref and not neutral_only:
            c_rev_conf = "probable"
            c_rev_reason = "commit_revert_subject_with_pr_ref"

        if c_rev_conf is not None:
            _submit_candidate(entity_key, {
                "link_id": f"revert:{entity_key}",
                "signal_class": "revert",
                "confidence": c_rev_conf,
                "occurred_at": fmt_ts(ev_dt),
                "days_since_merge": _days_since_merge(merged_dt, ev_dt),
                "horizons": horizons,
                "reason": c_rev_reason,
                "uncertainty_reason": None,
                "source_refs": list(source_refs),
                "evidence_digest": _evidence_digest({"class": "revert", "commit": csha, "reason": c_rev_reason}),
            })

        # 2b. Commit regression-fix evaluation (bound causal phrases + contradictory-attribution veto)
        has_fix = bool(FIX_TITLE_RE.match(subject) or FIX_BODY_RE.search(body))
        has_bound_causal = _has_bound_causal_regression(
            combined, repo, pr_number, target_shas, has_corrective_signal=has_fix
        )
        contradicted = _has_contradictory_causal_attribution(
            combined, repo, pr_number, target_shas, has_corrective_signal=has_fix
        )
        negated_target = (not has_bound_causal) and _has_negated_target_attribution(
            combined, repo, pr_number, target_shas
        )
        c_files = _normalize_code_files(c.get("files"))
        overlap_files = sorted(target_files & c_files) if (target_files and c_files) else []

        c_fix_conf: str | None = None
        c_fix_reason = ""
        if contradicted or negated_target:
            c_fix_conf = None
        elif has_bound_causal:
            c_fix_conf = "confirmed"
            c_fix_reason = "direct_commit_causal_regression_fix"
        elif text_ref and not neutral_only and has_fix and overlap_files:
            c_fix_conf = "probable"
            c_fix_reason = "direct_fix_commit_with_ref_and_file_overlap"

        if c_fix_conf is not None:
            _submit_candidate(entity_key, {
                "link_id": f"regression_fix:{entity_key}",
                "signal_class": "regression_fix",
                "confidence": c_fix_conf,
                "occurred_at": fmt_ts(ev_dt),
                "days_since_merge": _days_since_merge(merged_dt, ev_dt),
                "horizons": horizons,
                "reason": c_fix_reason,
                "uncertainty_reason": None,
                "overlapping_file_count": len(overlap_files),
                "source_refs": list(source_refs),
                "evidence_digest": _evidence_digest({"class": "regression_fix", "commit": csha, "reason": c_fix_reason}),
            })

    return list(by_entity.values())


def _link_reopened_issues(
    *,
    repo: str,
    pr_number: int,
    target_shas: set[str],
    follow_up: dict[str, Any],
    merged_dt: datetime,
    cutoff_dt: datetime,
    issue_timelines: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[str]]:
    """Chronologically associate each post-merge reopen with its immediately preceding closure
    strictly within cutoff_dt, rejecting contradictory attribution to another PR/commit."""
    links: list[dict[str, Any]] = []
    missing_issues: list[str] = []

    # Key candidates by (target_repo_lower, issue_num) so cross-repo closing references are never discarded!
    candidates: dict[tuple[str, int], tuple[str, str]] = {}
    for li in (follow_up.get("linked_issues") or []):
        if not isinstance(li, dict) or not _is_int(li.get("number")):
            continue
        t_repo = str(li.get("repo") or repo).strip()
        if not REPO_SLUG_RE.fullmatch(t_repo):
            continue
        num = int(li["number"])
        rel = str(li.get("relation") or "refs").lower()
        key = (t_repo.lower(), num)
        if rel in CLOSING_RELATIONS or key not in candidates:
            candidates[key] = (t_repo, rel)
    for xr in (follow_up.get("cross_references") or []):
        if not isinstance(xr, dict) or xr.get("kind") != "issue" or not _is_int(xr.get("number")):
            continue
        t_repo = str(xr.get("repo") or repo).strip()
        if not REPO_SLUG_RE.fullmatch(t_repo):
            continue
        candidates.setdefault((t_repo.lower(), int(xr["number"])), (t_repo, "cross_referenced"))

    # Case-insensitive index for explicit "owner/repo#num" timeline keys.
    tl_by_lower = {k.lower(): v for k, v in issue_timelines.items() if isinstance(k, str)}

    for (t_repo_l, inum), (t_repo, rel) in sorted(candidates.items()):
        is_closing_rel = rel in CLOSING_RELATIONS
        same_repo = (t_repo_l == repo.lower())
        issue_label = f"{inum}" if same_repo else f"{t_repo_l}#{inum}"
        tl_entry = tl_by_lower.get(f"{t_repo_l}#{inum}")
        if tl_entry is None and same_repo:
            tl_entry = issue_timelines.get(str(inum))
        if not isinstance(tl_entry, dict) or tl_entry.get("available") is False:
            if is_closing_rel:
                missing_issues.append(f"issue_timeline:{issue_label}:unavailable")
            continue
        if tl_entry.get("truncated") is True:
            missing_issues.append(f"issue_timeline:{issue_label}:truncated")
        events_raw = tl_entry.get("events")
        if not isinstance(events_raw, list):
            if is_closing_rel:
                missing_issues.append(f"issue_timeline:{issue_label}:invalid")
            continue

        # Filter strictly to events at or before cutoff_dt and sort chronologically!
        dated_events: list[tuple[datetime, int, dict[str, Any]]] = []
        for ev in events_raw:
            if not isinstance(ev, dict):
                continue
            ev_dt = parse_ts(ev.get("created_at"))
            if ev_dt is None:
                if ev.get("event") in ("closed", "reopened"):
                    missing_issues.append(f"issue_timeline:{issue_label}:undated_event")
                continue
            if ev_dt > cutoff_dt:
                continue
            eid = int(ev["id"]) if _is_int(ev.get("id")) else 0
            dated_events.append((ev_dt, eid, ev))
        dated_events.sort(key=lambda x: (x[0], x[1]))

        last_closed: tuple[datetime, dict[str, Any]] | None = None
        qualifying: list[tuple[str, datetime, int, str, str | None]] = []
        for ev_dt, eid, ev in dated_events:
            kind = ev.get("event")
            if kind == "closed":
                last_closed = (ev_dt, ev)
            elif kind == "reopened" and merged_dt < ev_dt <= cutoff_dt:
                if last_closed is not None:
                    c_dt, c_ev = last_closed
                    src_pr = c_ev.get("source_pr")
                    c_sha_raw = c_ev.get("commit_id")
                    c_sha = c_sha_raw.lower() if isinstance(c_sha_raw, str) and SHA_RE.fullmatch(c_sha_raw.lower()) else None

                    # Reject closures explicitly attributed to a different PR or unrelated commit SHA!
                    if _is_int(src_pr) and src_pr != pr_number:
                        continue
                    if c_sha is not None and target_shas and c_sha not in target_shas:
                        continue

                    explicit_match = (src_pr == pr_number) or (c_sha is not None and c_sha in target_shas)
                    near_merge = (-60.0 <= (c_dt - merged_dt).total_seconds() <= 300.0)
                    if explicit_match or (is_closing_rel and near_merge):
                        qualifying.append(("confirmed", ev_dt, eid, "closing_issue_reopened_after_merge", None))
                    elif is_closing_rel:
                        qualifying.append(("probable", ev_dt, eid, "linked_closing_issue_reopened_close_unverified", None))
                    else:
                        qualifying.append(("uncertain", ev_dt, eid, "non_closing_linked_issue_reopened", f"issue_linked_as_{rel}_not_closed_by_pr"))
                else:
                    if is_closing_rel:
                        qualifying.append(("probable", ev_dt, eid, "linked_closing_issue_reopened_close_unverified", None))
                    else:
                        qualifying.append(("uncertain", ev_dt, eid, "non_closing_linked_issue_reopened", f"issue_linked_as_{rel}_not_closed_by_pr"))

        if not qualifying:
            continue
        # Select strongest qualifying reopen separately per horizon (d7, d30, d90) so a later stronger
        # reopen never erases valid earlier-window evidence, then group identical winners across horizons!
        winners_to_horizons: dict[tuple[str, datetime, int, str, str | None], list[str]] = {}
        for days in HORIZONS_DAYS:
            w_end = merged_dt + timedelta(days=days)
            in_h = [q for q in qualifying if q[1] <= w_end]
            if not in_h:
                continue
            in_h.sort(key=lambda x: (-CONF_RANK[x[0]], x[1], x[2]))
            winners_to_horizons.setdefault(in_h[0], []).append(f"d{days}")

        multi_winners = len(winners_to_horizons) > 1
        for (best_conf, best_dt, best_id, best_reason, best_unc), w_horizons in winners_to_horizons.items():
            lid = (
                f"reopened_issue:{t_repo_l}#{inum}:{best_conf}"
                if multi_winners
                else f"reopened_issue:{t_repo_l}#{inum}"
            )
            links.append({
                "link_id": lid,
                "signal_class": "reopened_issue",
                "confidence": best_conf,
                "occurred_at": fmt_ts(best_dt),
                "days_since_merge": _days_since_merge(merged_dt, best_dt),
                "horizons": w_horizons,
                "reason": best_reason,
                "uncertainty_reason": best_unc,
                "reopen_count_in_window": len(qualifying),
                "source_refs": [
                    {"kind": "issue", "repo": t_repo, "number": inum, "event_id": best_id if best_id > 0 else None}
                ],
                "evidence_digest": _evidence_digest({
                    "class": "reopened_issue",
                    "repo": t_repo_l,
                    "issue": inum,
                    "event_id": best_id,
                    "reason": best_reason,
                    "horizons": w_horizons,
                }),
            })

    return links, missing_issues


def _link_deployment_failures(
    *,
    repo: str,
    pr_number: int,
    merge_sha: str | None,
    merged_dt: datetime,
    cutoff_dt: datetime,
    deployments: list[dict[str, Any]],
    deploy_check_runs: list[dict[str, Any]],
    incidents: list[dict[str, Any]],
    undated_gaps: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Order-independent transitive correlation across deployments, deploy check runs, and incidents.

    Step 1: Collect every qualifying signal with its explicit rollout IDs (dep_id, check_run_id) and (sha, env).
    Step 2: Union items sharing any explicit rollout ID transitively (works even without a deployment row).
    Step 3: Union clusters sharing (sha, env) ONLY when unambiguous and non-contradictory (at most one
            distinct deployment_id across the (sha, env) group so distinct rollout IDs never collapse).
    Step 4: Reduce each cluster deterministically (highest confidence, earliest timestamp, merged refs).
    """
    raw_items: list[dict[str, Any]] = []

    # 1. GitHub Deployments / deployment statuses
    for dep in deployments:
        if not isinstance(dep, dict):
            continue
        state = str(dep.get("status") or dep.get("state") or "").strip().lower()
        if state not in FAILED_DEPLOY_STATES:
            continue
        ev_dt = parse_ts(dep.get("status_at")) or parse_ts(dep.get("created_at"))
        if ev_dt is None:
            if undated_gaps is not None:
                undated_gaps.append("deployments:undated_entry")
            continue
        if not (merged_dt < ev_dt <= cutoff_dt):
            continue
        horizons = _horizons_for_event(merged_dt, ev_dt)
        if not horizons:
            continue

        d_sha = str(dep.get("sha") or "").lower()
        inc_prs = [x for x in (dep.get("included_prs") or []) if _is_int(x)]
        direct_sha = bool(merge_sha and d_sha == merge_sha.lower())
        in_bundle = pr_number in inc_prs

        confidence: str | None = None
        reason = ""
        uncertainty_reason: str | None = None
        if direct_sha and (not inc_prs or inc_prs == [pr_number]):
            confidence = "confirmed"
            reason = "deployment_failure_on_merge_commit"
        elif in_bundle and len(inc_prs) == 1:
            confidence = "probable"
            reason = "deployment_failure_sole_pr_in_release"
        elif (direct_sha or in_bundle) and len(inc_prs) > 1:
            confidence = "uncertain"
            reason = "deployment_failure_multi_pr_release_bundle"
            uncertainty_reason = f"bundled_with_{len(inc_prs)}_prs"

        if confidence is not None:
            dep_id = int(dep["id"]) if _is_int(dep.get("id")) else None
            cr_id = int(dep["check_run_id"]) if _is_int(dep.get("check_run_id")) else None
            env = _safe_token(dep.get("environment"), UNKNOWN)
            exp_ids: set[tuple[str, Any]] = set()
            if dep_id is not None:
                exp_ids.add(("dep", dep_id))
            if cr_id is not None:
                exp_ids.add(("check", cr_id))
            sha_env = (d_sha, env) if SHA_RE.fullmatch(d_sha) else None
            raw_items.append({
                "dep_id": dep_id,
                "check_id": cr_id,
                "inc_id": None,
                "bundled_multi_pr": len(inc_prs) > 1,
                "independent_causal": False,
                "explicit_ids": exp_ids,
                "sha_env": sha_env,
                "cand": {
                    "signal_class": "deployment_failure",
                    "confidence": confidence,
                    "occurred_at": fmt_ts(ev_dt),
                    "ev_dt": ev_dt,
                    "reason": reason,
                    "uncertainty_reason": uncertainty_reason,
                    "environment": env,
                    "source_refs": [{
                        "kind": "deployment",
                        "repo": repo,
                        "id": dep_id,
                        "sha": d_sha if SHA_RE.fullmatch(d_sha) else None,
                    }],
                    "digest_seed": {"class": "deployment_failure", "dep_id": dep_id, "sha": d_sha, "env": env, "reason": reason},
                },
            })

    # 2. Post-merge deploy/release check runs bound to merge_commit_sha
    for cr in deploy_check_runs:
        if not isinstance(cr, dict):
            continue
        concl = str(cr.get("conclusion") or "").strip().lower()
        if concl not in FAILED_CHECK_CONCLUSIONS:
            continue
        c_sha = str(cr.get("head_sha") or "").lower()
        if not merge_sha or c_sha != merge_sha.lower():
            continue
        ev_dt = parse_ts(cr.get("completed_at")) or parse_ts(cr.get("started_at"))
        if ev_dt is None:
            if undated_gaps is not None:
                undated_gaps.append("deploy_check_runs:undated_entry")
            continue
        if not (merged_dt < ev_dt <= cutoff_dt):
            continue
        if not _horizons_for_event(merged_dt, ev_dt):
            continue

        cid = int(cr["id"]) if _is_int(cr.get("id")) else None
        cr_dep_id = int(cr["deployment_id"]) if _is_int(cr.get("deployment_id")) else None
        env = _safe_token(cr.get("environment"), UNKNOWN)
        is_heuristic_only = bool(cr.get("name_heuristic_only") is True and cr_dep_id is None and env == UNKNOWN)
        exp_ids = set()
        if cr_dep_id is not None:
            exp_ids.add(("dep", cr_dep_id))
        if cid is not None:
            exp_ids.add(("check", cid))
        raw_items.append({
            "dep_id": cr_dep_id,
            "check_id": cid,
            "inc_id": None,
            "bundled_multi_pr": False,
            "independent_causal": False,
            "explicit_ids": exp_ids,
            "sha_env": (c_sha, env),
            "cand": {
                "signal_class": "deployment_failure",
                "confidence": "uncertain" if is_heuristic_only else "confirmed",
                "occurred_at": fmt_ts(ev_dt),
                "ev_dt": ev_dt,
                "reason": "post_merge_deploy_check_name_heuristic" if is_heuristic_only else "post_merge_deploy_check_failed_on_merge_sha",
                "uncertainty_reason": "check_run_name_heuristic_only" if is_heuristic_only else None,
                "environment": env,
                "source_refs": [{
                    "kind": "deploy_check_run",
                    "repo": repo,
                    "id": cid,
                    "sha": c_sha,
                }],
                "digest_seed": {"class": "deployment_failure", "check_id": cid, "sha": c_sha, "conclusion": concl},
            },
        })

    # 3. Optional sanitized deployment-incident feed (absent status defaults to UNKNOWN -> never confirmed!)
    for inc in incidents:
        if not isinstance(inc, dict):
            continue
        raw_st = inc.get("status")
        inc_status = raw_st.strip().lower() if isinstance(raw_st, str) and raw_st.strip() else UNKNOWN
        if inc_status in DISMISSED_INCIDENT_STATUSES:
            continue
        is_allowlisted_confirmed = inc_status in CONFIRMED_INCIDENT_STATUSES

        ev_dt = parse_ts(inc.get("occurred_at"))
        if ev_dt is None:
            if undated_gaps is not None:
                undated_gaps.append("incidents:undated_entry")
            continue
        if not (merged_dt < ev_dt <= cutoff_dt):
            continue
        if not _horizons_for_event(merged_dt, ev_dt):
            continue

        causal_pr = inc.get("causal_pr")
        if _is_int(causal_pr) and causal_pr != pr_number:
            continue

        inc_prs = [x for x in (inc.get("pr_numbers") or []) if _is_int(x)]
        inc_sha = str(inc.get("commit_sha") or "").lower()
        direct_sha = bool(merge_sha and inc_sha == merge_sha.lower())

        confidence = None
        reason = ""
        uncertainty_reason = None
        if causal_pr == pr_number and is_allowlisted_confirmed:
            confidence = "confirmed"
            reason = "deployment_incident_attributed_to_pr"
        elif direct_sha and (not inc_prs or inc_prs == [pr_number]) and is_allowlisted_confirmed:
            confidence = "confirmed"
            reason = "deployment_incident_on_merge_commit"
        elif pr_number in inc_prs and len(inc_prs) == 1 and is_allowlisted_confirmed:
            confidence = "probable"
            reason = "deployment_incident_single_pr_candidate"
        elif pr_number in inc_prs or direct_sha or causal_pr == pr_number:
            confidence = "uncertain"
            reason = "deployment_incident_ambiguous_attribution"
            uncertainty_reason = (
                f"bundled_with_{len(inc_prs)}_prs" if len(inc_prs) > 1 else f"incident_status_{_safe_token(inc_status)}"
            )

        if confidence is not None:
            iid = _safe_token(inc.get("id"), _canonical_digest12(inc))
            env = _safe_token(inc.get("environment"), UNKNOWN)
            inc_dep_id = int(inc["deployment_id"]) if _is_int(inc.get("deployment_id")) else None
            inc_cr_id = int(inc["check_run_id"]) if _is_int(inc.get("check_run_id")) else None
            exp_ids = {("inc", iid)}
            if inc_dep_id is not None:
                exp_ids.add(("dep", inc_dep_id))
            if inc_cr_id is not None:
                exp_ids.add(("check", inc_cr_id))
            sha_env = (inc_sha, env) if SHA_RE.fullmatch(inc_sha) else None
            raw_items.append({
                "dep_id": inc_dep_id,
                "check_id": inc_cr_id,
                "inc_id": iid,
                "bundled_multi_pr": len(inc_prs) > 1 and not (causal_pr == pr_number and is_allowlisted_confirmed),
                "independent_causal": bool(causal_pr == pr_number and is_allowlisted_confirmed),
                "explicit_ids": exp_ids,
                "sha_env": sha_env,
                "cand": {
                    "signal_class": "deployment_failure",
                    "confidence": confidence,
                    "occurred_at": fmt_ts(ev_dt),
                    "ev_dt": ev_dt,
                    "reason": reason,
                    "uncertainty_reason": uncertainty_reason,
                    "environment": env,
                    "source_refs": [{"kind": "incident", "repo": repo, "id": iid}],
                    "digest_seed": {"class": "deployment_failure", "incident": iid, "env": env, "reason": reason},
                },
            })

    if not raw_items:
        return []

    # Union-Find for order-independent transitive rollout correlation.
    n = len(raw_items)
    parent = list(range(n))

    def _find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def _union(a: int, b: int) -> None:
        ra, rb = _find(a), _find(b)
        if ra != rb:
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    # Step 1: Transitive union on every shared explicit rollout ID (dep_id, check_run_id, incident_id).
    owner_by_exp: dict[tuple[str, Any], int] = {}
    for idx, item in enumerate(raw_items):
        for eid in item["explicit_ids"]:
            prev_i = owner_by_exp.get(eid)
            if prev_i is None:
                owner_by_exp[eid] = idx
            else:
                _union(prev_i, idx)

    # Step 2: Order-invariant fallback correlation over IMMUTABLE explicit-ID connected components.
    # Build immutable explicit-ID components first, then evaluate fallback ambiguity across each
    # connected component of the candidate (sha, env) graph BEFORE applying any fallback unions!
    explicit_comps: dict[int, list[int]] = {}
    for idx in range(n):
        explicit_comps.setdefault(_find(idx), []).append(idx)

    comp_ids = sorted(explicit_comps.keys())
    comp_dep_ids: dict[int, set[int]] = {}
    comp_check_ids: dict[int, set[int]] = {}
    comp_inc_ids: dict[int, set[str]] = {}
    se_to_comps: dict[tuple[str, str], set[int]] = {}
    for cid in comp_ids:
        members = explicit_comps[cid]
        comp_dep_ids[cid] = {raw_items[i]["dep_id"] for i in members if raw_items[i]["dep_id"] is not None}
        comp_check_ids[cid] = {raw_items[i]["check_id"] for i in members if raw_items[i]["check_id"] is not None}
        comp_inc_ids[cid] = {raw_items[i]["inc_id"] for i in members if raw_items[i]["inc_id"] is not None}
        for i in members:
            se = raw_items[i]["sha_env"]
            if se is not None:
                se_to_comps.setdefault(se, set()).add(cid)

    # Build linear-space star adjacency over immutable explicit-ID components connected by shared (sha, env).
    adj: dict[int, set[int]] = {cid: set() for cid in comp_ids}
    for cset in se_to_comps.values():
        if len(cset) >= 2:
            ordered_c = sorted(cset)
            hub = ordered_c[0]
            for other in ordered_c[1:]:
                adj[hub].add(other)
                adj[other].add(hub)

    # Visit each connected component G of the candidate fallback graph once (completely order-invariant).
    visited_c: set[int] = set()
    for start_c in comp_ids:
        if start_c in visited_c:
            continue
        group: list[int] = []
        stack = [start_c]
        visited_c.add(start_c)
        while stack:
            cur_c = stack.pop()
            group.append(cur_c)
            for nxt in adj[cur_c]:
                if nxt not in visited_c:
                    visited_c.add(nxt)
                    stack.append(nxt)
        if len(group) < 2:
            continue
        # Merge G ONLY when unambiguous across the ENTIRE connected component:
        # at most 1 distinct deployment_id, at most 1 distinct check_run_id, AND at most 1 distinct incident_id!
        all_deps = set().union(*(comp_dep_ids[c] for c in group))
        all_checks = set().union(*(comp_check_ids[c] for c in group))
        all_incs = set().union(*(comp_inc_ids[c] for c in group))
        if len(all_deps) <= 1 and len(all_checks) <= 1 and len(all_incs) <= 1:
            anchor = group[0]
            for other in group[1:]:
                _union(anchor, other)

    # Step 3: Reduce each connected component deterministically (completely invariant to input order!).
    clusters: dict[int, list[dict[str, Any]]] = {}
    for idx, item in enumerate(raw_items):
        clusters.setdefault(_find(idx), []).append(item)

    links: list[dict[str, Any]] = []
    for members in clusters.values():
        dep_ids = sorted({m["dep_id"] for m in members if m["dep_id"] is not None})
        check_ids = sorted({m["check_id"] for m in members if m["check_id"] is not None})
        inc_ids = sorted({m["inc_id"] for m in members if m["inc_id"] is not None})
        if dep_ids:
            rkey = f"dep:{repo.lower()}:{dep_ids[0]}"
        elif check_ids:
            rkey = f"check:{repo.lower()}:{check_ids[0]}"
        elif inc_ids:
            rkey = f"incident:{repo.lower()}:{inc_ids[0]}"
        else:
            se_vals = sorted({m["sha_env"] for m in members if m["sha_env"] is not None})
            rkey = f"sha:{repo.lower()}:{se_vals[0][0][:12]}:{se_vals[0][1]}" if se_vals else f"dep:{repo.lower()}:{_canonical_digest12([m['cand']['digest_seed'] for m in members])}"

        earliest_dt = min(m["cand"]["ev_dt"] for m in members)
        merged_refs: list[dict[str, Any]] = []
        for m in members:
            merged_refs = _merge_source_refs(merged_refs, m["cand"]["source_refs"])

        # Preserve multi-PR deployment bundle ambiguity unless an independent PR-specific causal incident resolves it!
        has_multi_pr_bundle = any(m.get("bundled_multi_pr") for m in members)
        has_independent_causal = any(m.get("independent_causal") for m in members)
        if has_multi_pr_bundle and not has_independent_causal:
            bundle_members = [m for m in members if m.get("bundled_multi_pr")]
            best_m = max(
                bundle_members,
                key=lambda m: (CONF_RANK[m["cand"]["confidence"]], -m["cand"]["ev_dt"].timestamp(), m["cand"]["reason"]),
            )
        else:
            best_m = max(
                members,
                key=lambda m: (CONF_RANK[m["cand"]["confidence"]], -m["cand"]["ev_dt"].timestamp(), m["cand"]["reason"]),
            )
        c = best_m["cand"]
        envs = sorted({m["cand"]["environment"] for m in members if m["cand"]["environment"] != UNKNOWN})
        env_out = envs[0] if envs else UNKNOWN
        links.append({
            "link_id": f"deployment_failure:{rkey}",
            "signal_class": "deployment_failure",
            "confidence": c["confidence"],
            "occurred_at": fmt_ts(earliest_dt),
            "days_since_merge": _days_since_merge(merged_dt, earliest_dt),
            "horizons": _horizons_for_event(merged_dt, earliest_dt),
            "reason": c["reason"],
            "uncertainty_reason": c["uncertainty_reason"],
            "environment": env_out,
            "source_refs": merged_refs,
            "evidence_digest": _evidence_digest({
                "class": "deployment_failure",
                "rkey": rkey,
                "reason": c["reason"],
                "refs": merged_refs,
            }),
        })

    return links


# ---------------------------------------------------------------------------
# Record evaluation & window aggregation
# ---------------------------------------------------------------------------

def record_digest(record: dict[str, Any]) -> str:
    stable = {k: v for k, v in record.items() if k not in ("record_digest",)}
    return _canonical_digest12(stable)


def evaluate_pr_regressions(
    baseline: dict[str, Any],
    snapshot: Any,
    *,
    evaluated_at: str,
) -> dict[str, Any]:
    """Evaluate 7/30/90-day post-merge regression links for one delivery_baseline v1 record."""
    if not isinstance(baseline, dict):
        raise LinkageError("invalid_baseline_record", "Baseline record must be a JSON object")
    if baseline.get("schema_version") != 1 or baseline.get("record_kind") != "delivery_baseline":
        raise LinkageError("unsupported_baseline_schema", "Expected delivery_baseline schema_version 1")

    eval_dt = parse_ts(evaluated_at)
    if eval_dt is None:
        raise LinkageError("invalid_evaluated_at", "evaluated_at must be a valid UTC ISO-8601 timestamp")

    repo = validate_repo_slug((baseline.get("repository") or {}).get("repo"))
    pr_sec = baseline.get("pr") or {}
    pr_number = pr_sec.get("number")
    if not _is_int(pr_number) or pr_number < 1:
        raise LinkageError("invalid_pr_number", "pr.number must be a positive integer")

    pr_key = f"{repo.lower()}#{pr_number}"
    merged = bool(pr_sec.get("merged"))
    merged_dt = parse_ts(pr_sec.get("merged_at")) if merged else None
    merge_sha_raw = pr_sec.get("merge_commit_sha") or (baseline.get("merge") or {}).get("merge_commit_sha")
    merge_sha = merge_sha_raw.lower() if isinstance(merge_sha_raw, str) and SHA_RE.fullmatch(merge_sha_raw.lower()) else None
    raw_base_ref = pr_sec.get("base_ref") if isinstance(pr_sec.get("base_ref"), str) else None
    base_ref_missing = not raw_base_ref or raw_base_ref.strip().lower() == UNKNOWN
    base_ref = None if base_ref_missing else raw_base_ref.strip()

    target_shas: set[str] = set()
    if merge_sha:
        target_shas.add(merge_sha)
    if isinstance(pr_sec.get("head_sha"), str) and SHA_RE.fullmatch(pr_sec["head_sha"].lower()):
        target_shas.add(pr_sec["head_sha"].lower())
    for rev in (baseline.get("revisions") or []):
        if isinstance(rev, dict) and isinstance(rev.get("head_sha"), str) and SHA_RE.fullmatch(rev["head_sha"].lower()):
            target_shas.add(rev["head_sha"].lower())

    if not merged or merged_dt is None:
        windows = {
            f"d{d}": {
                "horizon_days": d,
                "status": "not_applicable_unmerged",
                "window_end_utc": None,
                "mature": False,
                "complete": False,
                "confirmed_count": 0,
                "probable_count": 0,
                "uncertain_count": 0,
                "by_class_confirmed": {},
                "missing_sources": [],
                "follow_up_escape_count": None,
            }
            for d in HORIZONS_DAYS
        }
        rec = {
            "schema_version": SCHEMA_VERSION,
            "record_kind": RECORD_KIND,
            "record_id": f"regression:v1:{pr_key}",
            "baseline_record_id": baseline.get("record_id") or f"delivery:v1:{pr_key}",
            "baseline_record_digest": baseline.get("record_digest"),
            "evaluated_at": fmt_ts(eval_dt),
            "repository": {"repo": repo},
            "pr": {"number": pr_number, "merged": False, "merged_at": None, "merge_commit_sha": None, "base_ref": base_ref},
            "links": {"confirmed": [], "probable": [], "uncertain": []},
            "windows": windows,
            "incomplete_windows": [],
            "immature_windows": [],
            "follow_up_escapes": {"7d": None, "30d": None, "90d": None},
            "missing_sources": [],
            "incomplete": False,
        }
        _assert_no_privacy_leak(rec)
        rec["record_digest"] = record_digest(rec)
        return rec

    repo_snap, missing_sources = normalize_repo_snapshot(snapshot, repo)
    if merge_sha is None:
        missing_sources.append("merge_commit_sha:missing")
    if base_ref_missing:
        missing_sources.append("base_ref:missing_or_unknown")
    # Propagate baseline PR timeline/issue-event collection gaps (which omit follow_up.cross_references).
    for bgap in (baseline.get("missing_data") or []):
        if isinstance(bgap, dict) and bgap.get("field") in ("timeline_events", "issue_events"):
            missing_sources.append(f"baseline_{bgap['field']}:{_safe_token(bgap.get('reason'), 'unavailable')}")
    if eval_dt < merged_dt:
        raise LinkageError("evaluated_at_before_merge", "evaluated_at cannot precede merged_at")

    cutoff_dt = min(eval_dt, merged_dt + timedelta(days=max(HORIZONS_DAYS)))
    all_links: list[dict[str, Any]] = []

    if repo_snap is not None:
        target_files_map = repo_snap.get("target_pr_files") if isinstance(repo_snap.get("target_pr_files"), dict) else {}
        target_files = _normalize_code_files(target_files_map.get(str(pr_number)))
        commits = repo_snap.get("commits") or []
        pull_requests = repo_snap.get("pull_requests") or []
        issue_timelines = repo_snap.get("issue_timelines") if isinstance(repo_snap.get("issue_timelines"), dict) else {}
        deployments = repo_snap.get("deployments") or []
        deploy_checks = repo_snap.get("deploy_check_runs") or []
        incidents = repo_snap.get("incidents") or []

        rev_fix_links = _evaluate_revert_and_fix_candidates(
            repo=repo,
            pr_number=pr_number,
            base_ref=base_ref,
            merge_sha=merge_sha,
            target_shas=target_shas,
            target_files=target_files,
            merged_dt=merged_dt,
            cutoff_dt=cutoff_dt,
            commits=commits,
            pull_requests=pull_requests,
            trunc_gaps=missing_sources,
        )
        issue_links, missing_issues = _link_reopened_issues(
            repo=repo,
            pr_number=pr_number,
            target_shas=target_shas,
            follow_up=baseline.get("follow_up") or {},
            merged_dt=merged_dt,
            cutoff_dt=cutoff_dt,
            issue_timelines=issue_timelines,
        )
        missing_sources.extend(missing_issues)
        deploy_links = _link_deployment_failures(
            repo=repo,
            pr_number=pr_number,
            merge_sha=merge_sha,
            merged_dt=merged_dt,
            cutoff_dt=cutoff_dt,
            deployments=deployments,
            deploy_check_runs=deploy_checks,
            incidents=incidents,
            undated_gaps=missing_sources,
        )
        all_links.extend(rev_fix_links)
        all_links.extend(issue_links)
        all_links.extend(deploy_links)

    deduped: dict[str, dict[str, Any]] = {}
    for lnk in all_links:
        lid = lnk["link_id"]
        prev = deduped.get(lid)
        if prev is None or CONF_RANK[lnk["confidence"]] > CONF_RANK[prev["confidence"]]:
            deduped[lid] = lnk

    ordered = sorted(deduped.values(), key=lambda x: (str(x["occurred_at"] or ""), x["signal_class"], x["link_id"]))
    confirmed_links = [x for x in ordered if x["confidence"] == "confirmed"]
    probable_links = [x for x in ordered if x["confidence"] == "probable"]
    uncertain_links = [x for x in ordered if x["confidence"] == "uncertain"]
    uniq_missing = sorted(set(missing_sources))

    windows: dict[str, dict[str, Any]] = {}
    incomplete_windows: list[str] = []
    immature_windows: list[str] = []
    follow_up_escapes: dict[str, int | None] = {}

    for days in HORIZONS_DAYS:
        wkey = f"d{days}"
        obs_key = f"{days}d"
        win_end = merged_dt + timedelta(days=days)
        is_mature = eval_dt >= win_end

        w_conf = [x for x in confirmed_links if wkey in x["horizons"]]
        w_prob = [x for x in probable_links if wkey in x["horizons"]]
        w_unc = [x for x in uncertain_links if wkey in x["horizons"]]

        by_class_conf: dict[str, int] = {}
        for x in w_conf:
            cls = x["signal_class"]
            by_class_conf[cls] = by_class_conf.get(cls, 0) + 1

        if not is_mature:
            w_status = "immature_open"
            immature_windows.append(wkey)
            escape_count: int | None = None
        elif uniq_missing:
            w_status = "incomplete"
            incomplete_windows.append(wkey)
            escape_count = None
        else:
            w_status = "mature_complete"
            escape_count = len(w_conf)

        follow_up_escapes[obs_key] = escape_count
        windows[wkey] = {
            "horizon_days": days,
            "status": w_status,
            "window_end_utc": fmt_ts(win_end),
            "mature": is_mature,
            "complete": (w_status == "mature_complete"),
            "confirmed_count": len(w_conf),
            "probable_count": len(w_prob),
            "uncertain_count": len(w_unc),
            "by_class_confirmed": by_class_conf,
            "missing_sources": list(uniq_missing),
            "follow_up_escape_count": escape_count,
        }

    rec = {
        "schema_version": SCHEMA_VERSION,
        "record_kind": RECORD_KIND,
        "record_id": f"regression:v1:{pr_key}",
        "baseline_record_id": baseline.get("record_id") or f"delivery:v1:{pr_key}",
        "baseline_record_digest": baseline.get("record_digest"),
        "evaluated_at": fmt_ts(eval_dt),
        "repository": {"repo": repo},
        "pr": {
            "number": pr_number,
            "merged": True,
            "merged_at": fmt_ts(merged_dt),
            "merge_commit_sha": merge_sha,
            "base_ref": base_ref,
        },
        "links": {
            "confirmed": confirmed_links,
            "probable": probable_links,
            "uncertain": uncertain_links,
        },
        "windows": windows,
        "incomplete_windows": incomplete_windows,
        "immature_windows": immature_windows,
        "follow_up_escapes": follow_up_escapes,
        "missing_sources": uniq_missing,
        "incomplete": bool(incomplete_windows or immature_windows),
    }
    _assert_no_privacy_leak(rec)
    rec["record_digest"] = record_digest(rec)
    return rec


# ---------------------------------------------------------------------------
# Read-only live GitHub collector & observation-protocol bridge (4.4 Scope B)
# ---------------------------------------------------------------------------

def _validate_api_path(path: str) -> str:
    if (
        not isinstance(path, str)
        or not path
        or ".." in path
        or "\x00" in path
        or any(ord(ch) < 32 for ch in path)
        or not API_PATH_RE.fullmatch(path)
    ):
        raise LinkageError("invalid_api_path", "Refusing unsafe GitHub API path")
    return path


def _gh_api_get(path: str) -> tuple[Any, str | None]:
    """Execute a strictly read-only GET via gh api; return (data, error_reason)."""
    safe_path = _validate_api_path(path)
    try:
        proc = subprocess.run(
            ["gh", "api", "--method", "GET", "--", safe_path],
            capture_output=True,
            text=True,
            timeout=API_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, "api_timeout"
    except OSError:
        return None, "gh_exec_error"
    if proc.returncode != 0:
        err = (proc.stderr or "").lower()
        if "403" in err or "401" in err:
            return None, "forbidden"
        if "404" in err:
            return None, "not_found"
        return None, "api_error"
    if len(proc.stdout.encode("utf-8")) > MAX_INPUT_BYTES:
        return None, "response_too_large"
    try:
        return json.loads(proc.stdout), None
    except (json.JSONDecodeError, RecursionError):
        return None, "invalid_json"


def _paginate_list(
    path_template: str,
    *,
    max_pages: int,
    api_get: Callable[[str], tuple[Any, str | None]],
    stop_check: Callable[[list[dict[str, Any]]], bool] | None = None,
) -> tuple[list[dict[str, Any]], bool, bool]:
    """Paginate a GitHub REST list endpoint; return (items, available, truncated)."""
    items: list[dict[str, Any]] = []
    for page in range(1, max_pages + 1):
        data, err = api_get(path_template.format(page=page))
        if err is not None or not isinstance(data, list):
            return items, False, False
        page_objs = [row for row in data if isinstance(row, dict)]
        items.extend(page_objs)
        if len(data) < 100:
            return items, True, False
        if stop_check is not None and stop_check(page_objs):
            return items, True, False
    # Reached max_pages with a full 100-item page -> explicitly mark truncated!
    return items, True, True


def collect_repo_followup_live(
    repo: str,
    baselines: list[dict[str, Any]],
    *,
    evaluated_at: str,
    max_pages: int = DEFAULT_MAX_PAGES,
    incidents: list[dict[str, Any]] | None = None,
    api_get: Callable[[str], tuple[Any, str | None]] | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Collect a sanitized post-merge repository follow-up snapshot via strictly read-only GitHub GETs."""
    fetcher = api_get or _gh_api_get
    collected_at = now_utc if now_utc is not None else datetime.now(timezone.utc)
    repo = validate_repo_slug(repo)
    eval_dt = parse_ts(evaluated_at)
    if eval_dt is None:
        raise LinkageError("invalid_evaluated_at", "evaluated_at must be a valid UTC ISO-8601 timestamp")
    if eval_dt > collected_at + timedelta(seconds=5):
        raise LinkageError("evaluated_at_in_future", "Live evaluated_at cannot exceed current UTC collection time")
    if not _is_int(max_pages) or max_pages < 1 or max_pages > 100:
        raise LinkageError("invalid_max_pages", "max_pages must be between 1 and 100")

    merged_targets = [
        b for b in baselines
        if isinstance(b, dict)
        and str((b.get("repository") or {}).get("repo") or "").lower() == repo.lower()
        and bool((b.get("pr") or {}).get("merged"))
        and parse_ts((b.get("pr") or {}).get("merged_at")) is not None
    ]
    if not merged_targets:
        return {
            "schema_version": 1,
            "repositories": {
                repo: {
                    "sources_available": {"commits": True, "pull_requests": True, "issue_timelines": True, "deployments": True},
                    "truncated": {"commits": False, "pull_requests": False, "issue_timelines": False, "deployments": False},
                    "target_pr_files": {},
                    "commits": [],
                    "pull_requests": [],
                    "issue_timelines": {},
                    "deployments": [],
                    "deploy_check_runs": [],
                    "incidents": list(incidents or []),
                }
            },
        }

    merged_dts: list[datetime] = []
    for b in merged_targets:
        mdt = parse_ts(b["pr"]["merged_at"])
        assert mdt is not None
        if eval_dt < mdt:
            raise LinkageError("evaluated_at_before_merge", "evaluated_at cannot precede merged_at")
        merged_dts.append(mdt)
    earliest_merge = min(merged_dts)
    latest_cutoff = min(
        eval_dt,
        max(mdt + timedelta(days=max(HORIZONS_DAYS)) for mdt in merged_dts),
    )
    since_iso = fmt_ts(earliest_merge) or ""
    until_iso = fmt_ts(latest_cutoff) or ""

    target_merge_shas = {
        str(msha).lower()
        for b in merged_targets
        for msha in ((b.get("pr") or {}).get("merge_commit_sha"), (b.get("merge") or {}).get("merge_commit_sha"))
        if isinstance(msha, str) and SHA_RE.fullmatch(msha.lower())
    }
    target_sha_prefixes: set[str] = {s[:7] for s in target_merge_shas}
    for b in merged_targets:
        hsha = (b.get("pr") or {}).get("head_sha")
        if isinstance(hsha, str) and SHA_RE.fullmatch(hsha.lower()):
            target_sha_prefixes.add(hsha.lower()[:7])
        for rev in (b.get("revisions") or []):
            if isinstance(rev, dict):
                rsha = rev.get("head_sha")
                if isinstance(rsha, str) and SHA_RE.fullmatch(rsha.lower()):
                    target_sha_prefixes.add(rsha.lower()[:7])

    # Determine target base branches (unique non-unknown base_refs).
    base_refs = sorted({
        str(b["pr"]["base_ref"]).strip()
        for b in merged_targets
        if isinstance((b.get("pr") or {}).get("base_ref"), str)
        and str(b["pr"]["base_ref"]).strip()
        and str(b["pr"]["base_ref"]).strip().lower() != UNKNOWN
    })
    if not base_refs:
        default_br = (merged_targets[0].get("repository") or {}).get("default_branch")
        if isinstance(default_br, str) and default_br.strip() and default_br.strip().lower() != UNKNOWN:
            base_refs = [default_br.strip()]

    target_pr_nums = {int(b["pr"]["number"]) for b in merged_targets}

    def _is_candidate_fix_or_revert(title: str, body: str, labels: list[str] | None = None) -> bool:
        combined_hint = f"{title}\n{body}"
        combined_lower = combined_hint.lower()
        return bool(
            REVERT_TITLE_RE.match(title)
            or FIX_TITLE_RE.match(title)
            or FIX_BODY_RE.search(combined_hint)
            or CAUSAL_GENERAL_RE.search(combined_hint)
            or FOLLOW_UP_FIX_RE.search(combined_hint)
            or GITHUB_PR_URL_RE.search(combined_hint)
            or (labels and (set(lbl.lower() for lbl in labels) & (REGRESSION_LABELS | FIX_LABELS)))
            or any(f"#{tn}" in combined_hint for tn in target_pr_nums)
            or any(pref in combined_lower for pref in target_sha_prefixes)
        )

    # Collect pull requests FIRST so backdated historical live runs can verify branch delivery via PR merged_at!
    is_historical_live = eval_dt < (collected_at - timedelta(seconds=60))

    # 1. Pull requests updated since earliest_merge - 2d (2-day buffer protects moving sort boundaries)
    pr_floor = earliest_merge - timedelta(days=2)
    prs_raw, prs_avail, prs_trunc = _paginate_list(
        f"repos/{repo}/pulls?state=all&sort=updated&direction=desc&per_page=100&page={{page}}",
        max_pages=max_pages,
        api_get=fetcher,
        stop_check=lambda page: bool(page) and (parse_ts(page[-1].get("updated_at")) or latest_cutoff) < pr_floor,
    )
    target_pr_files: dict[str, list[str]] = {}
    for pnum in sorted(target_pr_nums):
        f_rows, f_ok, f_tr = _paginate_list(
            f"repos/{repo}/pulls/{pnum}/files?per_page=100&page={{page}}",
            max_pages=min(max_pages, 5),
            api_get=fetcher,
        )
        if not f_ok:
            prs_avail = False
        if f_tr:
            prs_trunc = True
        if f_ok:
            target_pr_files[str(pnum)] = [
                str(f["filename"]) for f in f_rows if isinstance(f.get("filename"), str)
            ]

    prs_out: list[dict[str, Any]] = []
    seen_pr_nums: set[int] = set()
    verified_pr_merge_by_branch_sha: dict[tuple[str, str], tuple[int, str]] = {}
    pr_head_by_branch_sha: dict[tuple[str, str], tuple[int, str]] = {}
    for p in prs_raw:
        pnum = p.get("number")
        if not _is_int(pnum) or pnum < 1 or pnum in seen_pr_nums:
            continue
        seen_pr_nums.add(pnum)
        base_obj = p.get("base") if isinstance(p.get("base"), dict) else {}
        head_obj = p.get("head") if isinstance(p.get("head"), dict) else {}
        p_merged_at = p.get("merged_at")
        is_merged = bool(p_merged_at)
        p_labels = [
            str(lbl["name"]) for lbl in (p.get("labels") or [])
            if isinstance(lbl, dict) and isinstance(lbl.get("name"), str)
        ]
        msha_p = str(p.get("merge_commit_sha") or "").lower()
        hsha_p = str(head_obj.get("sha") or "").lower()
        bref_p = str(base_obj.get("ref") or "").strip()
        m_dt_p = parse_ts(p_merged_at) if is_merged else None
        if is_merged and bref_p and m_dt_p is not None:
            if SHA_RE.fullmatch(msha_p):
                verified_pr_merge_by_branch_sha[(bref_p, msha_p)] = (int(pnum), str(p_merged_at))
            if SHA_RE.fullmatch(hsha_p):
                prev_h = pr_head_by_branch_sha.get((bref_p, hsha_p))
                if prev_h is None or (parse_ts(prev_h[1]) or m_dt_p) > m_dt_p:
                    pr_head_by_branch_sha[(bref_p, hsha_p)] = (int(pnum), str(p_merged_at))
        pr_entry: dict[str, Any] = {
            "number": pnum,
            "state": "merged" if is_merged else str(p.get("state") or "open").lower(),
            "merged": is_merged,
            "created_at": p.get("created_at"),
            "merged_at": p_merged_at,
            "merge_commit_sha": p.get("merge_commit_sha"),
            "base_ref": base_obj.get("ref"),
            "title": str(p.get("title") or ""),
            "body": str(p.get("body") or ""),
            "labels": p_labels,
            "files": [],
        }
        # Reuse already-fetched files when a later target PR fixes an earlier target PR; otherwise fetch candidate fix/revert PR files.
        ev_t = parse_ts(p_merged_at) if is_merged else parse_ts(p.get("created_at"))
        if pnum in target_pr_nums:
            pr_entry["files"] = list(target_pr_files.get(str(pnum), []))
        elif ev_t is not None and earliest_merge < ev_t <= latest_cutoff:
            if _is_candidate_fix_or_revert(pr_entry["title"], pr_entry["body"], p_labels):
                pf_rows, pf_ok, pf_tr = _paginate_list(
                    f"repos/{repo}/pulls/{pnum}/files?per_page=100&page={{page}}",
                    max_pages=min(max_pages, 3),
                    api_get=fetcher,
                )
                if not pf_ok:
                    prs_avail = False
                if pf_tr:
                    prs_trunc = True
                if pf_ok:
                    pr_entry["files"] = [
                        str(f["filename"]) for f in pf_rows if isinstance(f.get("filename"), str)
                    ]
        prs_out.append(pr_entry)

    # 2. Default-branch post-merge commits (deduped by (branch, sha)).
    #    Correlate constituent commits with owning PRs & verified branch-delivery timestamps via
    #    first-parent walk (parents[0]), PR merge/head SHAs, and /commits/{sha}/pulls!
    commits_out: list[dict[str, Any]] = []
    commits_avail = bool(base_refs) and (not is_historical_live)
    commits_trunc = False
    seen_branch_shas: set[tuple[str, str]] = set()
    commit_files_cache: dict[str, list[str]] = {}
    commit_pulls_cache: dict[str, tuple[list[dict[str, Any]] | None, bool]] = {}
    for br in base_refs:
        br_q = quote(br, safe="")
        rows, ok, tr = _paginate_list(
            f"repos/{repo}/commits?sha={br_q}&since={quote(since_iso, safe=':')}&until={quote(until_iso, safe=':')}&per_page=100&page={{page}}",
            max_pages=max_pages,
            api_get=fetcher,
        )
        if not ok:
            commits_avail = False
        if tr:
            commits_trunc = True
        by_sha: dict[str, dict[str, Any]] = {}
        for row_c in rows:
            rsha = row_c.get("sha")
            if isinstance(rsha, str) and SHA_RE.fullmatch(rsha.lower()):
                by_sha.setdefault(rsha.lower(), row_c)
        has_parents_graph = any(isinstance(row_c.get("parents"), list) for row_c in rows)
        mainline_shas: set[str] = set()
        if has_parents_graph and rows:
            cur_s = str(rows[0].get("sha") or "").lower()
            while cur_s and cur_s in by_sha and cur_s not in mainline_shas:
                mainline_shas.add(cur_s)
                plist = by_sha[cur_s].get("parents")
                if isinstance(plist, list) and plist and isinstance(plist[0], dict):
                    cur_s = str(plist[0].get("sha") or "").lower()
                else:
                    break
        for c in rows:
            sha = c.get("sha")
            if not isinstance(sha, str) or not SHA_RE.fullmatch(sha.lower()):
                continue
            sha_low = sha.lower()
            bkey = (br, sha_low)
            if bkey in seen_branch_shas:
                continue
            seen_branch_shas.add(bkey)
            c_obj = c.get("commit") if isinstance(c.get("commit"), dict) else {}
            committer = c_obj.get("committer") if isinstance(c_obj.get("committer"), dict) else {}
            author = c_obj.get("author") if isinstance(c_obj.get("author"), dict) else {}
            raw_committed_at = committer.get("date") or author.get("date")
            msg = str(c_obj.get("message") or "")
            subj, _, body = msg.partition("\n")
            body_clean = body.lstrip("\n")
            is_constituent = has_parents_graph and (sha_low not in mainline_shas)
            is_cand_msg = _is_candidate_fix_or_revert(subj, body_clean)

            owning_pr_num: int | None = None
            eff_committed_at: Any = raw_committed_at
            known_owner = verified_pr_merge_by_branch_sha.get((br, sha_low)) or pr_head_by_branch_sha.get((br, sha_low))
            if known_owner is not None:
                owning_pr_num, eff_committed_at = known_owner
                own_dt = parse_ts(eff_committed_at)
                if own_dt is not None and own_dt > eval_dt:
                    continue
            elif is_historical_live:
                # Historical live run: never admit unverified commits before their branch delivery timestamp!
                continue
            elif is_constituent or is_cand_msg:
                # Correlate constituent or candidate commits with their owning merged PR via /commits/{sha}/pulls!
                if sha_low not in commit_pulls_cache:
                    pdata, perr = fetcher(f"repos/{repo}/commits/{sha_low}/pulls?per_page=100")
                    if perr is not None or not isinstance(pdata, list):
                        commit_pulls_cache[sha_low] = (None, False)
                    else:
                        commit_pulls_cache[sha_low] = ([row for row in pdata if isinstance(row, dict)], True)
                p_list, p_ok = commit_pulls_cache[sha_low]
                if not p_ok or p_list is None:
                    commits_avail = False
                    continue
                if len(p_list) >= 100:
                    commits_trunc = True
                matching_merged = []
                for pr_item in p_list:
                    pm_at = pr_item.get("merged_at")
                    p_base = str((pr_item.get("base") or {}).get("ref") or "").strip() if isinstance(pr_item.get("base"), dict) else ""
                    pm_dt = parse_ts(pm_at)
                    if pm_dt is not None and p_base == br and _is_int(pr_item.get("number")):
                        matching_merged.append((pm_dt, int(pr_item["number"]), str(pm_at)))
                if matching_merged:
                    matching_merged.sort(key=lambda x: (x[0], x[1]))
                    best_dt, owning_pr_num, eff_committed_at = matching_merged[0]
                    if best_dt > eval_dt:
                        continue
                elif is_constituent:
                    # Non-mainline constituent commit whose owning PR delivery on `br` could not be verified -> fail closed!
                    commits_avail = False
                    continue

            c_files: list[str] = []
            c_dt = parse_ts(eff_committed_at)
            if (
                c_dt is not None
                and earliest_merge < c_dt <= latest_cutoff
                and is_cand_msg
            ):
                if sha_low in commit_files_cache:
                    c_files = list(commit_files_cache[sha_low])
                else:
                    cf_max = min(max_pages, 3)
                    fetched_files: list[str] = []
                    cf_ok = True
                    cf_tr = False
                    for cf_page in range(1, cf_max + 1):
                        cdata, cerr = fetcher(f"repos/{repo}/commits/{sha_low}?per_page=100&page={cf_page}")
                        if cerr is not None or not isinstance(cdata, dict) or not isinstance(cdata.get("files"), list):
                            cf_ok = False
                            break
                        raw_cf = cdata["files"]
                        for fitem in raw_cf:
                            if isinstance(fitem, dict) and isinstance(fitem.get("filename"), str):
                                fetched_files.append(str(fitem["filename"]))
                        if len(raw_cf) < 100:
                            break
                    else:
                        cf_tr = True
                    if not cf_ok:
                        commits_avail = False
                    if cf_tr:
                        commits_trunc = True
                    if cf_ok:
                        commit_files_cache[sha_low] = fetched_files
                        c_files = list(fetched_files)
            commit_rec: dict[str, Any] = {
                "sha": sha_low,
                "committed_at": eff_committed_at,
                "subject": subj,
                "body": body_clean,
                "branch": br,
                "files": c_files,
            }
            if owning_pr_num is not None:
                commit_rec["owning_pr_number"] = owning_pr_num
                commit_rec["delivered_at"] = eff_committed_at
            commits_out.append(commit_rec)

    # 3. Linked issue timelines (same-repo and cross-repo!)
    issue_candidates: set[tuple[str, int]] = set()
    for b in merged_targets:
        fu = b.get("follow_up") or {}
        for li in (fu.get("linked_issues") or []):
            if isinstance(li, dict) and _is_int(li.get("number")):
                t_repo = str(li.get("repo") or repo).strip()
                if REPO_SLUG_RE.fullmatch(t_repo):
                    issue_candidates.add((t_repo, int(li["number"])))
        for xr in (fu.get("cross_references") or []):
            if isinstance(xr, dict) and xr.get("kind") == "issue" and _is_int(xr.get("number")):
                t_repo = str(xr.get("repo") or repo).strip()
                if REPO_SLUG_RE.fullmatch(t_repo):
                    issue_candidates.add((t_repo, int(xr["number"])))

    issue_timelines: dict[str, dict[str, Any]] = {}
    for t_repo, inum in sorted(issue_candidates, key=lambda x: (x[0].lower(), x[1])):
        ev_rows, ev_ok, ev_tr = _paginate_list(
            f"repos/{t_repo}/issues/{inum}/events?per_page=100&page={{page}}",
            max_pages=max_pages,
            api_get=fetcher,
        )
        t_key = str(inum) if t_repo.lower() == repo.lower() else f"{t_repo.lower()}#{inum}"
        filtered_evs = [
            {
                "id": e.get("id"),
                "event": e.get("event"),
                "created_at": e.get("created_at"),
                "commit_id": e.get("commit_id"),
            }
            for e in ev_rows
            if e.get("event") in ("closed", "reopened")
        ]
        issue_timelines[t_key] = {
            "available": ev_ok,
            "truncated": ev_tr,
            "events": filtered_evs,
        }

    # 4. Deployments and their statuses scoped directly to target merge commit SHAs
    deps_avail = True
    deps_trunc = False
    deps_out: list[dict[str, Any]] = []
    seen_dep_ids: set[int] = set()
    for msha in sorted(target_merge_shas):
        deps_raw, ok_d, tr_d = _paginate_list(
            f"repos/{repo}/deployments?sha={msha}&per_page=100&page={{page}}",
            max_pages=max_pages,
            api_get=fetcher,
        )
        if not ok_d:
            deps_avail = False
        if tr_d:
            deps_trunc = True
        for dep in deps_raw:
            did = dep.get("id")
            if not _is_int(did) or int(did) in seen_dep_ids:
                continue
            seen_dep_ids.add(int(did))
            dsha = str(dep.get("sha") or msha).lower()
            st_rows, st_ok, st_tr = _paginate_list(
                f"repos/{repo}/deployments/{did}/statuses?per_page=100&page={{page}}",
                max_pages=min(max_pages, 3),
                api_get=fetcher,
            )
            if not st_ok:
                deps_avail = False
            if st_tr:
                deps_trunc = True
            for st in st_rows:
                state = str(st.get("state") or "").lower()
                if state in FAILED_DEPLOY_STATES:
                    deps_out.append({
                        "id": did,
                        "sha": dsha,
                        "environment": dep.get("environment") or st.get("environment") or UNKNOWN,
                        "created_at": dep.get("created_at"),
                        "status": state,
                        "status_at": st.get("created_at") or st.get("updated_at") or dep.get("created_at"),
                    })

    # 5. Post-merge deploy/release check runs on target merge commit SHAs (paginated)
    deploy_checks_out: list[dict[str, Any]] = []
    dcr_avail = True
    dcr_trunc = False
    for msha in sorted(target_merge_shas):
        fetched = 0
        total_reported: int | None = None
        sha_ok = True
        for page in range(1, max_pages + 1):
            data, err = fetcher(f"repos/{repo}/commits/{msha}/check-runs?filter=all&per_page=100&page={page}")
            if err is not None or not isinstance(data, dict) or not isinstance(data.get("check_runs"), list):
                dcr_avail = False
                sha_ok = False
                break
            if _is_int(data.get("total_count")):
                total_reported = int(data["total_count"])
            runs = [r for r in data["check_runs"] if isinstance(r, dict)]
            fetched += len(runs)
            for cr in runs:
                concl = str(cr.get("conclusion") or "").lower()
                name = str(cr.get("name") or "")
                if concl in FAILED_CHECK_CONCLUSIONS and DEPLOY_CHECK_NAME_RE.search(name):
                    deploy_checks_out.append({
                        "id": cr.get("id"),
                        "head_sha": msha,
                        "name": name,
                        "conclusion": concl,
                        "started_at": cr.get("started_at"),
                        "completed_at": cr.get("completed_at"),
                        "name_heuristic_only": True,
                    })
            if len(runs) < 100 or (total_reported is not None and fetched >= total_reported):
                break
        else:
            if total_reported is None or fetched < total_reported:
                dcr_trunc = True
        # Always mark truncated when pagination ends below GitHub's reported total_count (even after a short/empty page)!
        if sha_ok and total_reported is not None and fetched < total_reported:
            dcr_trunc = True

    issue_timelines_avail = all(bool(v.get("available")) for v in issue_timelines.values())
    issue_timelines_trunc = any(bool(v.get("truncated")) for v in issue_timelines.values())
    sources_available: dict[str, bool] = {
        "commits": commits_avail,
        "pull_requests": prs_avail,
        "issue_timelines": issue_timelines_avail,
        "deployments": deps_avail,
        "deploy_check_runs": dcr_avail,
    }
    truncated_map: dict[str, bool] = {
        "commits": commits_trunc,
        "pull_requests": prs_trunc,
        "issue_timelines": issue_timelines_trunc,
        "deployments": deps_trunc,
        "deploy_check_runs": dcr_trunc,
    }
    return {
        "schema_version": 1,
        "repositories": {
            repo: {
                "sources_available": sources_available,
                "truncated": truncated_map,
                "target_pr_files": target_pr_files,
                "commits": commits_out,
                "pull_requests": prs_out,
                "issue_timelines": issue_timelines,
                "deployments": deps_out,
                "deploy_check_runs": deploy_checks_out,
                "incidents": list(incidents or []),
            }
        },
    }


def export_observation_escapes(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Export observation-protocol.py compatible follow_up_escapes envelope with separate uncertainty counts."""
    eval_values = sorted({str(r.get("evaluated_at") or "") for r in records if r.get("evaluated_at")})
    by_pr: dict[str, dict[str, Any]] = {}
    for rec in records:
        repo = rec["repository"]["repo"]
        num = rec["pr"]["number"]
        pr_key = f"{repo.lower()}#{num}"
        entry = {
            "repo": repo,
            "pr_number": num,
            "evaluated_at": rec["evaluated_at"],
            "follow_up_escapes": dict(rec["follow_up_escapes"]),
            "probable_total": len(rec["links"]["probable"]),
            "uncertain_total": len(rec["links"]["uncertain"]),
            "probable_counts": {
                f"{d}d": rec["windows"][f"d{d}"]["probable_count"] for d in HORIZONS_DAYS
            },
            "uncertain_counts": {
                f"{d}d": rec["windows"][f"d{d}"]["uncertain_count"] for d in HORIZONS_DAYS
            },
            "incomplete_windows": list(rec["incomplete_windows"]),
            "immature_windows": list(rec["immature_windows"]),
            "regression_record_digest": rec["record_digest"],
        }
        if pr_key in by_pr:
            if by_pr[pr_key] != entry:
                raise LinkageError("duplicate_pr_record", f"Conflicting regression records for {pr_key}")
            continue
        by_pr[pr_key] = entry
    out = {
        "schema_version": SCHEMA_VERSION,
        "record_kind": "observation_follow_up_escapes",
        "evaluated_at": eval_values[0] if len(eval_values) == 1 else None,
        "by_pr": by_pr,
    }
    _assert_no_privacy_leak(out)
    return out


# ---------------------------------------------------------------------------
# Markdown formatting & CLI
# ---------------------------------------------------------------------------

def format_markdown(records: list[dict[str, Any]]) -> str:
    lines = [
        "# Post-Merge Regression Linkage (`v1`)",
        "",
        "| PR | 7d | 30d | 90d | Confirmed | Probable | Uncertain | Incomplete / Immature |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for rec in records:
        pr_label = f"`{rec['repository']['repo']}#{rec['pr']['number']}`"
        wins = rec["windows"]

        def _wcell(k: str) -> str:
            w = wins[k]
            if w["status"] == "mature_complete":
                return f"`{w['confirmed_count']}` (mature)"
            return f"`{w['status']}`"

        gaps = [f"{k}:incomplete" for k in rec["incomplete_windows"]] + [
            f"{k}:immature" for k in rec["immature_windows"]
        ]
        gap_str = ", ".join(f"`{g}`" for g in gaps) if gaps else "`none`"
        lines.append(
            f"| {pr_label} | {_wcell('d7')} | {_wcell('d30')} | {_wcell('d90')} "
            f"| `{len(rec['links']['confirmed'])}` | `{len(rec['links']['probable'])}` "
            f"| `{len(rec['links']['uncertain'])}` | {gap_str} |"
        )
    return "\n".join(lines) + "\n"


def _load_baseline_records(path: Path) -> list[dict[str, Any]]:
    raw = read_json_or_jsonl(path)
    items = raw if isinstance(raw, list) else [raw]
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise LinkageError("invalid_baseline_record", f"Record {idx} must be a JSON object")
        repo = validate_repo_slug((item.get("repository") or {}).get("repo"))
        num = (item.get("pr") or {}).get("number")
        if not _is_int(num) or num < 1:
            raise LinkageError("invalid_pr_number", f"records[{idx}].pr.number invalid")
        pk = f"{repo.lower()}#{num}"
        if pk in seen:
            raise LinkageError("duplicate_baseline_record", f"Duplicate PR record: {pk}")
        seen.add(pk)
        out.append(item)
    return out


def _load_incidents_by_repo(path: Path) -> dict[str, list[dict[str, Any]]]:
    raw = read_json_or_jsonl(path)
    # A 1-line JSONL incident file parses as a single JSON object with a string `repo` field; normalize it to a list!
    if isinstance(raw, dict) and isinstance(raw.get("repo"), str):
        raw = [raw]
    if isinstance(raw, dict):
        out: dict[str, list[dict[str, Any]]] = {}
        for k, v in raw.items():
            rk = validate_repo_slug(k).lower()
            if not isinstance(v, list) or any(not isinstance(x, dict) for x in v):
                raise LinkageError("invalid_incidents_file", "Incidents map values must be lists of objects")
            out[rk] = v
        return out
    if isinstance(raw, list):
        out = {}
        for idx, item in enumerate(raw):
            if not isinstance(item, dict) or not isinstance(item.get("repo"), str):
                raise LinkageError("invalid_incidents_file", f"incidents[{idx}] must be an object with repo")
            rk = validate_repo_slug(item["repo"]).lower()
            out.setdefault(rk, []).append(item)
        return out
    raise LinkageError("invalid_incidents_file", "Incidents file must be a JSON object or list")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Link post-merge reverts, regression fixes, reopened issues, and deployment failures over 7/30/90 days."
    )
    p.add_argument("--records", required=True, help="Path to delivery-baseline.py v1 JSON or JSONL records.")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--snapshot", help="Path to offline sanitized post-merge repository follow-up snapshot JSON.")
    src.add_argument("--live", action="store_true", help="Collect follow-up snapshots via strictly read-only GitHub API calls.")
    p.add_argument("--incidents", help="Optional sanitized deployment-incidents JSON/JSONL file (used with --live).")
    p.add_argument("--max-pages", type=int, default=DEFAULT_MAX_PAGES, help="Max 100-item API pages per source in --live mode (default 10).")
    p.add_argument("--evaluated-at", help="Explicit UTC ISO-8601 cutoff (required with --snapshot; defaults to current UTC in --live mode).")
    p.add_argument(
        "--format",
        choices=("json", "jsonl", "markdown", "observation-escapes"),
        default="json",
        help="Output format.",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        baselines = _load_baseline_records(Path(args.records))
        if args.live:
            # Capture wall-clock collection time BEFORE reading live GitHub state and reject future cutoffs!
            collected_now = datetime.now(timezone.utc)
            evaluated_at = args.evaluated_at or fmt_ts(collected_now)
            assert evaluated_at is not None
            eval_parsed = parse_ts(evaluated_at)
            if eval_parsed is None:
                raise LinkageError("invalid_evaluated_at", "evaluated_at must be a valid UTC ISO-8601 timestamp")
            if eval_parsed > collected_now + timedelta(seconds=5):
                raise LinkageError("evaluated_at_in_future", "Live evaluated_at cannot exceed current UTC collection time")
            incidents_by_repo = _load_incidents_by_repo(Path(args.incidents)) if args.incidents else {}
            repos_seen = sorted({b["repository"]["repo"] for b in baselines}, key=str.lower)
            combined_repos: dict[str, Any] = {}
            for repo in repos_seen:
                repo_baselines = [b for b in baselines if b["repository"]["repo"].lower() == repo.lower()]
                snap_one = collect_repo_followup_live(
                    repo,
                    repo_baselines,
                    evaluated_at=evaluated_at,
                    max_pages=args.max_pages,
                    incidents=incidents_by_repo.get(repo.lower()),
                    now_utc=collected_now,
                )
                combined_repos.update(snap_one["repositories"])
            snapshot: Any = {"schema_version": 1, "repositories": combined_repos}
        else:
            if args.incidents:
                raise LinkageError("incidents_requires_live", "--incidents is only supported with --live")
            if not args.evaluated_at:
                raise LinkageError("missing_evaluated_at", "--evaluated-at is required with --snapshot")
            evaluated_at = args.evaluated_at
            snapshot = read_json_or_jsonl(Path(args.snapshot))

        results = [
            evaluate_pr_regressions(base, snapshot, evaluated_at=evaluated_at)
            for base in baselines
        ]
        if args.format == "markdown":
            sys.stdout.write(format_markdown(results))
        elif args.format == "jsonl":
            for rec in results:
                sys.stdout.write(json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
        elif args.format == "observation-escapes":
            sys.stdout.write(json.dumps(export_observation_escapes(results), indent=2, sort_keys=True, ensure_ascii=False) + "\n")
        else:
            payload: Any = results[0] if len(results) == 1 else results
            sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
        return 0
    except (LinkageError, RecursionError, OSError) as err:
        code = err.code if isinstance(err, LinkageError) else type(err).__name__.lower()
        sys.stderr.write(f"regression-linkage error: {code}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
