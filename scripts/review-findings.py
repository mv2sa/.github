#!/usr/bin/env python3
"""Normalize structured finding evidence from review-evidence.py JSON."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from functools import lru_cache
import hashlib
from html import escape
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any


SCHEMA_VERSION = 1
COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
SEVERITIES = {"P0", "P1", "P2", "unknown"}
CATEGORIES = {
    "correctness",
    "security",
    "reliability",
    "data_integrity",
    "compatibility",
    "performance",
    "test_coverage",
    "other",
    "unknown",
}
RELATIONSHIPS = {
    "incomplete_fix",
    "missed_original",
    "sibling_instance",
    "regression",
    "contradictory_advice",
    "scope_change",
    "unknown",
}
MODE_VALUES = {"full", "delta", "base-sync", "legacy"}
VERDICT_VALUES = {"approved", "needs-changes", "changes_requested", "commented", "dismissed"}
ACTOR_RE = re.compile(r"^[A-Za-z0-9_.\[\]-]{1,100}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
EVENT_ID_RE = re.compile(r"^[1-9][0-9]{0,19}$")
TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$")
REF_RE = re.compile(r"^[^\x00-\x20\x7f~^:?*\\\[]+$")
FINDING_ID_RE = re.compile(r"^(?:comment:[1-9][0-9]{0,19}(?::[0-9]{1,3})?|review-comment:[1-9][0-9]{0,19}|review:[1-9][0-9]{0,19})$")
FAILURE_CATEGORIES = {
    "unknown",
    "rate_limited",
    "rate-limit",
    "quota",
    "auth",
    "model-route",
    "transport",
    "missing-credentials",
    "runner-timeout",
    "launch",
    "killed",
    "malformed-output",
    "unverified-free-route",
    "provider-internal",
    "provider-timeout",
    "invalid-request",
    "invalid-output",
    "model-not-found",
    "context-limit",
    "http-429",
    "unsupported-operation",
    "content-filter",
}
FAILURE_KINDS = {"unknown", "unable_to_review", "provider_attempt_failed", "quota"}
EXCLUSIONS = {"advisory", "benchmark", "dismissed"}


def _valid_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 2_147_483_647


def _valid_index(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 199


def _valid_sha(value: Any) -> bool:
    return isinstance(value, str) and COMMIT_SHA_RE.fullmatch(value) is not None


def _timestamp_instant(value: Any) -> datetime | None:
    if not isinstance(value, str) or len(value) > 40 or TIMESTAMP_RE.fullmatch(value) is None:
        return None
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return None
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _safe_id(value: Any) -> int | str | None:
    if isinstance(value, int) and not isinstance(value, bool) and 0 < value <= 9_223_372_036_854_775_807:
        return value
    if isinstance(value, str) and EVENT_ID_RE.fullmatch(value) is not None:
        return value
    return None


def _safe_actor(value: Any) -> str | None:
    return value if isinstance(value, str) and ACTOR_RE.fullmatch(value) is not None else None


def _safe_timestamp(value: Any) -> str | None:
    instant = _timestamp_instant(value)
    if instant is None:
        return None
    return instant.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _safe_mode(value: Any) -> str | None:
    return value if isinstance(value, str) and value in MODE_VALUES else None


def _safe_verdict(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower().replace(" ", "-")
    return normalized if normalized in VERDICT_VALUES else None


def _safe_review_coverage(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str) and value.upper() in ("COMPLETE", "INCOMPLETE"):
        return value.upper()
    return "INCOMPLETE"


def _safe_ref(value: Any) -> str | None:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 255
        or REF_RE.fullmatch(value) is None
        or not _git_valid_ref(value)
    ):
        return None
    return value


@lru_cache(maxsize=1024)
def _git_valid_ref(value: str) -> bool:
    try:
        result = subprocess.run(
            ["git", "check-ref-format", f"refs/heads/{value}"],
            cwd=Path(__file__).resolve().parent.parent,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def _safe_count(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 200 else None


def _safe_finding_id(value: Any) -> str | None:
    return value if isinstance(value, str) and FINDING_ID_RE.fullmatch(value) is not None else None


def _same_scalar(left: Any, right: Any) -> bool:
    return left == right and isinstance(left, (str, int, type(None))) and not isinstance(left, bool)


def _earlier(target: dict[str, Any], finding: dict[str, Any]) -> bool:
    if (
        target["source"] == finding["source"]
        and str(target["source_id"]) == str(finding["source_id"])
    ):
        return target["index"] < finding["index"]
    target_round, finding_round = target["round"], finding["round"]
    target_time = _timestamp_instant(target["submitted"])
    finding_time = _timestamp_instant(finding["submitted"])
    target_base_ref = _scope(target)[0]
    finding_base_ref = _scope(finding)[0]
    same_base_ref = target_base_ref is not None and target_base_ref == finding_base_ref
    if same_base_ref and target_round is not None and finding_round is not None:
        if target_round != finding_round:
            return target_round < finding_round and (
                not target_time or not finding_time or target_time < finding_time
            )
    return bool(target_time and finding_time and target_time < finding_time)


def _finding_coverage_key(finding: dict[str, Any]) -> str:
    if finding["source"] == "comment":
        return f"comment:{finding['source_id']}"
    return f"review-comment:{finding['source_id']}"


def _coverage_eligible(finding: dict[str, Any], coverage: dict[str, dict[str, Any]]) -> bool:
    row = coverage.get(_finding_coverage_key(finding))
    if row is None or row.get("invalid_count") != 0:
        return False
    if any(
        row.get(field) != finding.get(field)
        for field in ("reviewer", "head", "round", "mode", "submitted")
    ):
        return False
    if finding["source"] == "comment":
        return (
            row.get("status") == "present"
            and isinstance(row.get("finding_count"), int)
            and row["finding_count"] > finding["index"]
        )
    return row.get("status") == "inline_only" and row.get("finding_count") == 1


def _valid_path(value: Any) -> bool:
    if not isinstance(value, str) or not value or len(value) > 512 or any(ord(ch) < 32 for ch in value):
        return False
    normalized = value.replace("\\", "/")
    return not normalized.startswith("/") and not re.match(r"^[A-Za-z]:", normalized) and ".." not in normalized.split("/")


def _scope(finding: dict[str, Any]) -> tuple[str | None, str | None]:
    nested = finding.get("scope") if isinstance(finding.get("scope"), dict) else {}
    base_ref = finding.get("base_ref", nested.get("base_ref"))
    base_sha = finding.get("base_sha", nested.get("base_sha"))
    return (
        _safe_ref(base_ref),
        base_sha.lower() if _valid_sha(base_sha) else None,
    )


def _finding_key(finding: dict[str, Any]) -> str:
    payload = {
        "category": finding["category"],
        "severity": finding["severity"],
        "evidence_digest": finding["evidence_digest"],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _validate_record(record: Any) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise ValueError("Each evidence record must be a JSON object.")
    repo = record.get("repo")
    number = record.get("number")
    if not isinstance(repo, str) or not REPO_RE.fullmatch(repo) or not _valid_int(number):
        raise ValueError("Evidence record must include a repository and positive PR number.")
    if "findings" in record and not isinstance(record["findings"], list):
        raise ValueError(f"{repo}#{number} field findings must be a list.")
    if "findingCoverage" in record and not isinstance(record["findingCoverage"], list):
        raise ValueError(f"{repo}#{number} field findingCoverage must be a list.")
    if "evidence" in record and not isinstance(record["evidence"], list):
        raise ValueError(f"{repo}#{number} field evidence must be a list.")
    if "failures" in record and not isinstance(record["failures"], list):
        raise ValueError(f"{repo}#{number} field failures must be a list.")
    if "invalid" in record and not isinstance(record["invalid"], list):
        raise ValueError(f"{repo}#{number} field invalid must be a list.")
    for field in ("dismissedReviews", "unresolvedWrappers"):
        if field in record and not isinstance(record[field], list):
            raise ValueError(f"{repo}#{number} field {field} must be a list.")
    return record


def _load_records(path: Path) -> list[dict[str, Any]]:
    allowed_root = Path.cwd().resolve()
    resolved_path = path.resolve()
    try:
        resolved_path.relative_to(allowed_root)
    except ValueError as exc:
        raise ValueError("Input path must resolve inside the current working directory.") from exc
    text = resolved_path.read_text(encoding="utf-8")
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        parsed = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                parsed.append(json.loads(line))
            except (json.JSONDecodeError, RecursionError) as exc:
                raise ValueError(f"Invalid JSON or JSONL at line {line_number}.") from exc
    if isinstance(parsed, dict) and isinstance(parsed.get("records"), list):
        parsed = parsed["records"]
    if isinstance(parsed, dict):
        parsed = [parsed]
    if not isinstance(parsed, list):
        raise ValueError("Input must be one review-evidence object, an array, or JSONL.")
    records = [_validate_record(row) for row in parsed]
    seen: dict[tuple[str, int], str] = {}
    for record in records:
        key = (record["repo"], record["number"])
        fingerprint = json.dumps(record, sort_keys=True, separators=(",", ":"))
        if key in seen and seen[key] != fingerprint:
            raise ValueError(
                f"Multiple snapshots for {key[0]}#{key[1]} differ; provide one reconciled evidence snapshot."
            )
        seen[key] = fingerprint
    return records


def _event_ref(finding: dict[str, Any]) -> dict[str, Any]:
    return {
        "finding_id": finding["finding_id"],
        "source": finding["source"],
        "source_id": finding["source_id"],
        "index": finding["index"],
    }


def _location(finding: dict[str, Any]) -> tuple[str, int | None, int]:
    start_line = finding.get("start_line")
    if start_line is None or start_line == finding["line"]:
        start_line = finding["line"]
    return finding["path"], start_line, finding["line"]


def _overlaps(left: dict[str, Any], right: dict[str, Any]) -> bool:
    if left["path"] != right["path"]:
        return False
    left_start = left.get("start_line") or left["line"]
    right_start = right.get("start_line") or right["line"]
    return left_start <= right["line"] and right_start <= left["line"]


def _review_history(record: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for row in record.get("evidence") or []:
        if not isinstance(row, dict):
            continue
        source = row.get("source")
        if source not in ("comment", "review"):
            continue
        if source == "comment" and (row.get("advisory") is not False or row.get("benchmark") is not False):
            continue
        actor, event_id = row.get("actor"), row.get("id")
        actor, event_id = _safe_actor(actor), _safe_id(event_id)
        if actor is None or event_id is None:
            continue
        out.append(
            dict(
                source=source,
                actor=actor,
                id=event_id,
                head=row.get("head").lower() if _valid_sha(row.get("head")) else None,
                submitted=_safe_timestamp(row.get("submitted")),
                state=_safe_verdict(row.get("state")) or "",
                round=row.get("round") if _valid_int(row.get("round")) else None,
                mode=_safe_mode(row.get("mode")),
                review_coverage=_safe_review_coverage(row.get("coverage")),
                scope=(_safe_ref(row.get("base")), row.get("baseSha").lower() if _valid_sha(row.get("baseSha")) else None),
            )
        )
    return out


def _validate_finding(raw: Any, record: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    finding_id = raw.get("finding_id")
    source = raw.get("source")
    source_id = raw.get("source_id")
    index = raw.get("index")
    parent_review_id = raw.get("parent_review_id")
    reviewer = raw.get("reviewer")
    head = raw.get("head")
    path = raw.get("path")
    line = raw.get("line")
    start_line = raw.get("start_line")
    severity = raw.get("severity")
    category = raw.get("category")
    digest = raw.get("evidence_digest")
    relationship = raw.get("relationship")
    related = raw.get("related_finding")
    raw_verdict = raw.get("verdict")
    valid = (
        isinstance(finding_id, str)
        and 1 <= len(finding_id) <= 96
        and source in ("comment", "review_comment")
        and _safe_id(source_id) is not None
        and _valid_index(index)
        and _safe_actor(reviewer) is not None
        and _valid_sha(head)
        and _valid_path(path)
        and _valid_int(line)
        and (start_line is None or (_valid_int(start_line) and start_line <= line))
        and isinstance(severity, str) and severity in SEVERITIES
        and isinstance(category, str) and category in CATEGORIES
        and isinstance(digest, str) and DIGEST_RE.fullmatch(digest) is not None
        and (relationship is None or (isinstance(relationship, str) and relationship in RELATIONSHIPS))
        and (
            related is None
            or (
                isinstance(related, str)
                and re.fullmatch(r"(?:comment:[1-9][0-9]*:[0-9]{1,3}|review-comment:[1-9][0-9]*)", related) is not None
            )
        )
    )
    if not valid:
        return None
    round_number = raw.get("round")
    if round_number is not None and not _valid_int(round_number):
        return None
    mode = raw.get("mode")
    if mode is not None and _safe_mode(mode) is None:
        return None
    mode = _safe_mode(mode)
    submitted = raw.get("submitted")
    if submitted is not None and _safe_timestamp(submitted) is None:
        return None
    submitted = _safe_timestamp(submitted)
    base_ref, base_sha = raw.get("base_ref"), raw.get("base_sha")
    if base_ref is not None and _safe_ref(base_ref) is None:
        return None
    base_ref = _safe_ref(base_ref)
    if base_sha is not None and not _valid_sha(base_sha):
        return None
    if base_sha is None:
        base_sha = None
    source_id_text = str(source_id)
    if source == "comment":
        if parent_review_id is not None or raw_verdict is not None:
            return None
        expected_id = f"comment:{source_id_text}:{index}"
        source_row = next(
            (
                row
                for row in record.get("evidence") or []
                if isinstance(row, dict)
                and row.get("source") == "comment"
                and str(row.get("id")) == source_id_text
                and row.get("advisory") is False
                and row.get("benchmark") is False
            ),
            None,
        )
        if source_row is None:
            return None
        row_head = source_row.get("head")
        row_head = row_head.lower() if _valid_sha(row_head) else None
        row_round = source_row.get("round") if _valid_int(source_row.get("round")) else None
        row_mode = source_row.get("mode") if isinstance(source_row.get("mode"), str) and source_row.get("mode") else None
        row_submitted = _safe_timestamp(source_row.get("submitted"))
        row_base_ref = source_row.get("base") if isinstance(source_row.get("base"), str) and source_row.get("base") else None
        row_base_sha = source_row.get("baseSha")
        row_base_sha = row_base_sha.lower() if _valid_sha(row_base_sha) else None
        if (
            finding_id != expected_id
            or reviewer != source_row.get("actor")
            or (head.lower() if isinstance(head, str) else None) != row_head
            or round_number != row_round
            or mode != row_mode
            or submitted != row_submitted
            or base_ref != row_base_ref
            or (base_sha.lower() if _valid_sha(base_sha) else None) != row_base_sha
        ):
            return None
    else:
        parent_review_id = _safe_id(parent_review_id)
        if parent_review_id is None:
            return None
        expected_id = f"review-comment:{source_id_text}"
        parent = next(
            (
                row
                for row in record.get("evidence") or []
                if isinstance(row, dict)
                and row.get("source") == "review"
                and str(row.get("id")) == str(parent_review_id)
                and row.get("actor") == reviewer
            ),
            None,
        )
        parent_verdict = _safe_verdict(parent.get("state")) if parent is not None else None
        verdict = _safe_verdict(raw_verdict)
        coverage_row = next(
            (
                row
                for row in record.get("findingCoverage") or []
                if isinstance(row, dict)
                and row.get("finding_id") == expected_id
                and row.get("status") == "inline_only"
            ),
            None,
        )
        if (
            finding_id != expected_id
            or index != 0
            or parent is None
            or verdict is None
            or verdict != parent_verdict
            or coverage_row is None
            or reviewer != coverage_row.get("reviewer")
            or (head.lower() if isinstance(head, str) else None)
            != (coverage_row.get("head").lower() if _valid_sha(coverage_row.get("head")) else None)
            or submitted != _safe_timestamp(coverage_row.get("submitted"))
            or verdict != _safe_verdict(coverage_row.get("verdict"))
            or round_number != (coverage_row.get("round") if _valid_int(coverage_row.get("round")) else None)
            or mode != (coverage_row.get("mode") if isinstance(coverage_row.get("mode"), str) else None)
            or not _valid_sha(parent.get("head"))
            or parent.get("head").lower() != head.lower()
            or round_number != (parent.get("round") if _valid_int(parent.get("round")) else None)
            or mode != _safe_mode(parent.get("mode"))
            or base_ref != _safe_ref(parent.get("base"))
            or base_sha != (parent.get("baseSha").lower() if _valid_sha(parent.get("baseSha")) else None)
        ):
            return None
    out = {
        "finding_id": finding_id,
        "source": source,
        "source_id": source_id,
        "index": index,
        "parent_review_id": parent_review_id,
        "verdict": verdict if source == "review_comment" else None,
        "repo": record["repo"],
        "number": record["number"],
        "reviewer": reviewer,
        "head": head.lower() if isinstance(head, str) else None,
        "submitted": submitted,
        "round": round_number,
        "mode": mode,
        "scope": {"base_ref": base_ref, "base_sha": base_sha},
        "path": path,
        "start_line": start_line,
        "line": line,
        "severity": severity,
        "category": category,
        "evidence_digest": digest,
        "finding_key": _finding_key(raw),
        "related_finding": related,
        "relationship_claim": relationship,
    }
    return out


def _relation_result(
    finding: dict[str, Any],
    target: dict[str, Any] | None,
    history: list[dict[str, Any]],
    coverage: dict[str, dict[str, Any]],
    findings: list[dict[str, Any]],
) -> tuple[str, str, str]:
    if not _coverage_eligible(finding, coverage):
        return "unknown", "unknown", "The finding's source coverage is missing, invalid, or inconsistent."
    claim = finding.get("relationship_claim")
    if claim is None:
        if finding["round"] == 1:
            return "new", "not_applicable", "This is a first-round observation."
        return "unknown", "unknown", "No cross-round relationship was asserted."
    if claim == "unknown":
        return "unknown", "unknown", "The reviewer marked the relationship as ambiguous."
    if claim == "missed_original":
        if finding["round"] is not None and finding["round"] > 1 and finding["severity"] in ("P0", "P1"):
            return "missed_original", "reviewer_attributed", "Later-round high-severity finding explicitly marked as missed."
        return "unknown", "unknown", "Missed-original evidence requires a later round and P0/P1 severity."
    if target is None:
        return "unknown", "unknown", "The referenced finding is absent, excluded, or conflicting."
    if target["repo"] != finding["repo"] or target["number"] != finding["number"]:
        return "unknown", "unknown", "The referenced finding is not from this PR."
    if not _coverage_eligible(target, coverage):
        return "unknown", "unknown", "The referenced finding's source coverage is missing, invalid, or inconsistent."
    if claim in ("incomplete_fix", "sibling_instance", "contradictory_advice") and not (
        all(_scope(target)) and all(_scope(finding))
    ):
        return "unknown", "unknown", "Both review scopes must be known for this relationship."
    if claim != "contradictory_advice" and target["reviewer"] != finding["reviewer"]:
        return "unknown", "unknown", "The referenced finding is not from this PR and reviewer."
    if not _earlier(target, finding):
        return "unknown", "unknown", "The referenced finding cannot be verified as earlier."

    if claim == "incomplete_fix":
        valid = (
            target["head"] is not None
            and finding["head"] is not None
            and target["head"] != finding["head"]
            and target["path"] == finding["path"]
            and target["category"] != "unknown"
            and target["category"] == finding["category"]
        )
        reason = "Different reviewed revision; same file and finding category."
    elif claim == "sibling_instance":
        valid = (
            target["head"] == finding["head"]
            and target["category"] != "unknown"
            and target["category"] == finding["category"]
            and _location(target) != _location(finding)
        )
        reason = "Same revision and category; distinct file location."
    elif claim == "contradictory_advice":
        valid = (
            target["head"] == finding["head"]
            and target["category"] in (finding["category"], "unknown")
            and _overlaps(target, finding)
            and target["evidence_digest"] != finding["evidence_digest"]
        )
        reason = "Same revision and overlapping location; distinct evidence payloads."
    elif claim == "scope_change":
        before, after = _scope(target), _scope(finding)
        valid = all(before) and all(after) and before != after
        reason = "Both review scopes are known and differ."
    elif claim == "regression":
        target_scope, finding_scope = _scope(target), _scope(finding)
        valid = (
            target["head"] is not None
            and finding["head"] is not None
            and target["head"] != finding["head"]
            and target["path"] == finding["path"]
            and target["category"] != "unknown"
            and target["category"] == finding["category"]
            and _overlaps(target, finding)
            and all(target_scope)
            and target_scope == finding_scope
        )
        clean_between = False
        for event in history:
            if (
                event["source"] != "comment"
                or event["actor"] != finding["reviewer"]
                or event["state"] != "approved"
                or event["mode"] != "full"
                or event["review_coverage"] == "INCOMPLETE"
                or not _valid_sha(event["head"])
                or event["head"] in (target["head"], finding["head"])
                or not all(event["scope"])
                or event["scope"] != target_scope
            ):
                continue
            event_finding = dict(
                target,
                source="comment",
                source_id=event["id"],
                index=0,
                round=event["round"],
                submitted=event["submitted"],
            )
            event_is_between = _earlier(target, event_finding) and _earlier(event_finding, finding)
            marker = coverage.get(f"comment:{event['id']}")
            event_findings = [
                other
                for other in findings
                if other["source"] == "comment"
                and str(other["source_id"]) == str(event["id"])
                and other["reviewer"] == event["actor"]
            ]
            if (
                not event_is_between
                or not marker
                or marker.get("status") != "present"
                or marker.get("invalid_count") != 0
                or marker.get("finding_count") != len(event_findings)
            ):
                continue
            same_class_present = any(
                other["path"] == target["path"]
                and other["category"] == target["category"]
                and _overlaps(other, target)
                for other in event_findings
            )
            if not same_class_present:
                clean_between = True
                break
        valid = valid and clean_between
        reason = "A present structured marker with no matching finding in an intervening full review is required."
    else:
        return "unknown", "unknown", "Unsupported relationship value."
    if valid:
        return claim, "structurally_consistent", reason
    return "unknown", "unknown", reason


def _coverage_event_fields(event: dict[str, Any]) -> dict[str, Any]:
    return {
        "reviewer": _safe_actor(event.get("actor")),
        "head": event.get("head").lower() if _valid_sha(event.get("head")) else None,
        "round": event.get("round") if _valid_int(event.get("round")) else None,
        "mode": _safe_mode(event.get("mode")),
        "submitted": _safe_timestamp(event.get("submitted")),
        "verdict": _safe_verdict(event.get("state")),
        "review_coverage": _safe_review_coverage(event.get("coverage")),
    }


def _public_coverage(
    raw: Any,
    repo: str,
    number: int,
    expected: dict[str, Any] | None = None,
) -> dict[str, Any]:
    row = raw if isinstance(raw, dict) else {}
    finding_id = _safe_finding_id(row.get("finding_id"))
    reviewer = _safe_actor(row.get("reviewer"))
    head = row.get("head").lower() if _valid_sha(row.get("head")) else None
    round_number = row.get("round") if _valid_int(row.get("round")) else None
    mode = _safe_mode(row.get("mode"))
    submitted = _safe_timestamp(row.get("submitted"))
    status = row.get("status")
    if status not in ("present", "missing", "invalid", "excluded", "inline_only", "unknown"):
        status = "invalid"
    finding_count = _safe_count(row.get("finding_count"))
    invalid_count = _safe_count(row.get("invalid_count"))
    verdict = _safe_verdict(row.get("verdict"))
    raw_review_coverage = row.get("review_coverage")
    review_coverage = _safe_review_coverage(raw_review_coverage)
    raw_exclusion = row.get("exclusion")
    exclusion = raw_exclusion if isinstance(raw_exclusion, str) and raw_exclusion in EXCLUSIONS else None

    malformed = (
        not isinstance(raw, dict)
        or finding_id is None
        or finding_count is None
        or invalid_count is None
        or (row.get("reviewer") is not None and reviewer is None)
        or (row.get("head") is not None and head is None)
        or (row.get("round") is not None and round_number is None)
        or (row.get("mode") is not None and mode is None)
        or (row.get("submitted") is not None and submitted is None)
        or (row.get("verdict") is not None and verdict is None)
        or (
            raw_review_coverage is not None
            and not (
                isinstance(raw_review_coverage, str)
                and raw_review_coverage.upper() in ("COMPLETE", "INCOMPLETE")
            )
        )
        or (raw_exclusion is not None and exclusion is None)
        or row.get("status") not in ("present", "missing", "invalid", "excluded", "inline_only", "unknown")
    )
    if expected is not None:
        for field in ("finding_id", "reviewer", "head", "round", "mode", "submitted", "verdict"):
            actual = {
                "finding_id": finding_id,
                "reviewer": reviewer,
                "head": head,
                "round": round_number,
                "mode": mode,
                "submitted": submitted,
                "verdict": verdict,
            }[field]
            if actual != expected.get(field):
                malformed = True
        expected_count = expected.get("finding_count")
        if finding_count != expected_count:
            malformed = True
        if expected.get("indexes_contiguous") is False:
            malformed = True
        if exclusion != expected.get("exclusion"):
            malformed = True
        allowed_statuses = expected.get("statuses")
        if allowed_statuses is not None and status not in allowed_statuses:
            malformed = True
        if expected.get("require_zero_invalid") and invalid_count != 0:
            malformed = True
        if expected.get("require_positive_invalid") and invalid_count < 1:
            malformed = True
        if expected.get("require_head") and head is None:
            malformed = True
        if any(expected.get("require_fields", {}).get(field) and value is None for field, value in {
            "round": round_number,
            "mode": mode,
            "verdict": verdict,
        }.items()):
            malformed = True
        if expected.get("status") is not None and status != expected["status"]:
            malformed = True
        if expected.get("check_verdict") and status == "present" and not expected.get("verdict_consistent"):
            malformed = True
        expected_review_coverage = expected.get("review_coverage")
        if raw_review_coverage is not None and review_coverage != expected_review_coverage:
            malformed = True
        review_coverage = expected_review_coverage
    if status == "present" and invalid_count != 0:
        malformed = True
    if status == "missing" and (finding_count != 0 or invalid_count != 0):
        malformed = True
    if status == "invalid" and invalid_count == 0:
        malformed = True
    if malformed:
        status = "invalid"
        invalid_count = max(1, invalid_count or 0)
    return {
        "repo": repo,
        "number": number,
        "finding_id": finding_id,
        "reviewer": reviewer,
        "head": head,
        "submitted": submitted,
        "round": round_number,
        "mode": mode,
        "status": status,
        "finding_count": finding_count if finding_count is not None else 0,
        "invalid_count": invalid_count if invalid_count is not None else 1,
        "verdict": verdict,
        "review_coverage": review_coverage,
        "exclusion": exclusion,
    }


def _reconcile_coverage(
    record: dict[str, Any],
    record_findings: list[dict[str, Any]],
    repo: str,
    number: int,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    events: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in record.get("evidence") or []:
        if not isinstance(event, dict) or event.get("source") not in ("comment", "review"):
            continue
        source_id = _safe_id(event.get("id"))
        if source_id is not None:
            events.setdefault((event["source"], str(source_id)), []).append(event)

    findings_by_id: dict[str, list[dict[str, Any]]] = {}
    for finding in record_findings:
        findings_by_id.setdefault(finding["finding_id"], []).append(finding)

    def expected_for(finding_id: str) -> dict[str, Any] | None:
        match = re.fullmatch(r"comment:([1-9][0-9]{0,19})", finding_id)
        if match:
            event_rows = events.get(("comment", match[1]), [])
            if len(event_rows) != 1:
                return None
            event = event_rows[0]
            fields = _coverage_event_fields(event)
            excluded = event.get("advisory") is True or event.get("benchmark") is True
            benchmark_unknown = event.get("advisory") is not False or event.get("benchmark") is None
            matching = [
                finding for finding in record_findings
                if finding["source"] == "comment" and str(finding["source_id"]) == match[1]
            ]
            verdict = fields["verdict"]
            has_blocking_finding = any(finding["severity"] in ("P0", "P1") for finding in matching)
            verdict_consistent = (
                (verdict == "approved" and not has_blocking_finding)
                or (verdict == "needs-changes" and has_blocking_finding)
            )
            if excluded:
                allowed_statuses = {"excluded"}
                exclusion = "advisory" if event.get("advisory") is True else "benchmark"
                expected_count = 0
            elif benchmark_unknown:
                allowed_statuses = {"unknown"}
                exclusion = None
                expected_count = 0
            else:
                allowed_statuses = {"present", "missing", "invalid"}
                exclusion = None
                expected_count = len(matching)
            return {
                "finding_id": finding_id,
                **fields,
                "finding_count": expected_count,
                "indexes_contiguous": sorted(finding["index"] for finding in matching)
                == list(range(len(matching))),
                "exclusion": exclusion,
                "statuses": allowed_statuses,
                "require_head": True,
                "require_fields": {"round": True, "mode": True, "verdict": True},
                "check_verdict": True,
                "verdict_consistent": verdict_consistent,
            }

        match = re.fullmatch(r"review:([1-9][0-9]{0,19})", finding_id)
        if match:
            event_rows = events.get(("review", match[1]), [])
            special_rows = [
                ("dismissedReviews", row)
                for row in record.get("dismissedReviews") or []
                if isinstance(row, dict) and str(_safe_id(row.get("id"))) == match[1]
            ]
            special_rows.extend(
                ("unresolvedWrappers", row)
                for row in record.get("unresolvedWrappers") or []
                if isinstance(row, dict) and str(_safe_id(row.get("id"))) == match[1]
            )
            if special_rows:
                if event_rows or len(special_rows) != 1:
                    return None
                collection, special = special_rows[0]
                fields = _coverage_event_fields(special)
                dismissed = (
                    collection == "dismissedReviews"
                    and special.get("state") == "DISMISSED"
                    and all(fields[name] is not None for name in ("reviewer", "head", "submitted"))
                )
                return {
                    "finding_id": finding_id,
                    **fields,
                    "finding_count": 0,
                    "exclusion": "dismissed" if dismissed else None,
                    "statuses": {"excluded"} if dismissed else {"unknown"},
                }
            if len(event_rows) != 1 or event_rows[0].get("actor") == "custom":
                return None
            event = event_rows[0]
            fields = _coverage_event_fields(event)
            return {
                "finding_id": finding_id,
                **fields,
                "finding_count": sum(
                    finding["source"] == "review_comment"
                    and str(finding.get("parent_review_id")) == match[1]
                    for finding in record_findings
                ),
                "exclusion": None,
                "status": "inline_only",
                "require_zero_invalid": True,
                "require_head": True,
            }

        match = re.fullmatch(r"review-comment:([1-9][0-9]{0,19})", finding_id)
        if match:
            candidates = findings_by_id.get(finding_id, [])
            if len(candidates) != 1:
                return None
            finding = candidates[0]
            return {
                "finding_id": finding_id,
                "reviewer": finding["reviewer"],
                "head": finding["head"],
                "submitted": finding["submitted"],
                "round": finding["round"],
                "mode": finding["mode"],
                "verdict": finding["verdict"],
                "finding_count": 1,
                "exclusion": None,
                "status": "inline_only",
                "require_zero_invalid": True,
            }
        return None

    supplied = record.get("findingCoverage") or []
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    valid_ids: set[str] = set()
    for raw in supplied:
        raw_id = raw.get("finding_id") if isinstance(raw, dict) else None
        finding_id = _safe_finding_id(raw_id)
        expected = expected_for(finding_id) if finding_id else None
        duplicate = finding_id in seen if finding_id else False
        if finding_id:
            seen.add(finding_id)
        normalized = _public_coverage(raw, repo, number, None if duplicate else expected)
        if expected is None or duplicate:
            normalized["status"] = "invalid"
            normalized["invalid_count"] = max(1, normalized["invalid_count"])
        elif normalized["status"] != "invalid":
            valid_ids.add(finding_id)
        rows.append(normalized)

    for (source, source_id), event_rows in events.items():
        if len(event_rows) != 1:
            rows.append(_public_coverage({}, repo, number))
            continue
        event = event_rows[0]
        if source == "comment":
            if event.get("actor") != "custom":
                continue
            finding_id = f"comment:{source_id}"
            if finding_id in seen:
                continue
            if event.get("advisory") is True or event.get("benchmark") is True:
                status, exclusion = "excluded", "advisory" if event.get("advisory") is True else "benchmark"
            elif event.get("advisory") is not False or event.get("benchmark") is None:
                status, exclusion = "unknown", None
            else:
                status, exclusion = "missing", None
            fields = _coverage_event_fields(event)
            rows.append(_public_coverage({
                "finding_id": finding_id,
                **fields,
                "status": status,
                "finding_count": 0,
                "invalid_count": 0,
                "exclusion": exclusion,
            }, repo, number))
            seen.add(finding_id)
        elif source == "review" and event.get("actor") != "custom":
            finding_id = f"review:{source_id}"
            if finding_id in seen:
                continue
            fields = _coverage_event_fields(event)
            count = sum(
                finding["source"] == "review_comment"
                and str(finding.get("parent_review_id")) == source_id
                for finding in record_findings
            )
            rows.append(_public_coverage({
                "finding_id": finding_id,
                **fields,
                "status": "inline_only",
                "finding_count": count,
                "invalid_count": 0,
            }, repo, number, expected_for(finding_id)))
            seen.add(finding_id)

    for collection in ("dismissedReviews", "unresolvedWrappers"):
        for special in record.get(collection) or []:
            if not isinstance(special, dict):
                rows.append(_public_coverage({}, repo, number))
                continue
            source_id = _safe_id(special.get("id"))
            if source_id is None:
                rows.append(_public_coverage({}, repo, number))
                continue
            finding_id = f"review:{source_id}"
            if finding_id in seen:
                continue
            fields = _coverage_event_fields(special)
            dismissed = (
                collection == "dismissedReviews"
                and special.get("state") == "DISMISSED"
                and all(fields[name] is not None for name in ("reviewer", "head", "submitted"))
            )
            rows.append(_public_coverage({
                "finding_id": finding_id,
                **fields,
                "status": "excluded" if dismissed else "unknown",
                "finding_count": 0,
                "invalid_count": 0,
                "exclusion": "dismissed" if dismissed else None,
            }, repo, number, expected_for(finding_id)))
            seen.add(finding_id)

    for finding in record_findings:
        if finding["source"] != "review_comment" or finding["finding_id"] in seen:
            continue
        rows.append(_public_coverage({
            "finding_id": finding["finding_id"],
            "reviewer": finding["reviewer"],
            "head": finding["head"],
            "submitted": finding["submitted"],
            "round": finding["round"],
            "mode": finding["mode"],
            "status": "invalid",
            "finding_count": 1,
            "invalid_count": 1,
            "verdict": None,
            "exclusion": None,
        }, repo, number))
        seen.add(finding["finding_id"])

    for invalid in record.get("invalid") or []:
        if not isinstance(invalid, dict):
            rows.append(_public_coverage({}, repo, number))
            continue
        source_id = _safe_id(invalid.get("id"))
        finding_id = f"comment:{source_id}" if source_id is not None else None
        rows.append(_public_coverage({
            "finding_id": finding_id,
            "status": "invalid",
            "finding_count": 0,
            "invalid_count": 1,
        }, repo, number))

    for event in record.get("evidence") or []:
        if (
            isinstance(event, dict)
            and event.get("source") in ("comment", "review")
            and (_safe_id(event.get("id")) is None or _safe_actor(event.get("actor")) is None)
        ):
            rows.append(_public_coverage({
                "status": "invalid",
                "finding_count": 0,
                "invalid_count": 1,
            }, repo, number))

    by_event = {
        row["finding_id"]: row
        for row in rows
        if isinstance(row.get("finding_id"), str)
    }
    return rows, by_event


def analyze(records: list[dict[str, Any]]) -> dict[str, Any]:
    unique_records: dict[tuple[str, int], dict[str, Any]] = {}
    snapshots: dict[tuple[str, int], str] = {}
    duplicate_snapshots = 0
    for raw in records:
        record = _validate_record(raw)
        key = (record["repo"], record["number"])
        fingerprint = json.dumps(record, sort_keys=True, separators=(",", ":"))
        if key in snapshots:
            if snapshots[key] != fingerprint:
                raise ValueError(f"Multiple snapshots for {key[0]}#{key[1]} differ; provide one reconciled evidence snapshot.")
            duplicate_snapshots += 1
            continue
        snapshots[key] = fingerprint
        unique_records[key] = record

    findings: list[dict[str, Any]] = []
    coverage_rows: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    invalid_findings: list[dict[str, Any]] = []
    histories: dict[tuple[str, int], list[dict[str, Any]]] = {}
    coverage_by_event: dict[tuple[str, int], dict[str, dict[str, Any]]] = {}
    source_findings: dict[tuple[str, int, str], dict[str, Any]] = {}
    findings_by_record: dict[tuple[str, int], list[dict[str, Any]]] = {}
    source_conflicts: set[tuple[str, int, str]] = set()
    duplicate_observations = 0

    for key, record in unique_records.items():
        histories[key] = _review_history(record)
        for raw in record.get("findings") or []:
            finding = _validate_finding(raw, record)
            if finding is None:
                invalid_findings.append(
                    dict(
                        repo=key[0],
                        number=key[1],
                        source_id=_safe_id(raw.get("source_id")) if isinstance(raw, dict) else None,
                    )
                )
                continue
            finding_key = (finding["repo"], finding["number"], finding["finding_id"])
            existing = source_findings.get(finding_key)
            if existing is None:
                source_findings[finding_key] = finding
                findings.append(finding)
                findings_by_record.setdefault(key, []).append(finding)
            elif existing == finding:
                duplicate_observations += 1
            else:
                source_conflicts.add(finding_key)
        for failure in record.get("failures") or []:
            if isinstance(failure, dict):
                failures.append(
                    dict(
                        repo=key[0],
                        number=key[1],
                        reviewer=_safe_actor(failure.get("actor")) or "unknown",
                        head=failure.get("head").lower() if _valid_sha(failure.get("head")) else None,
                        source_id=_safe_id(failure.get("id")),
                        submitted=_safe_timestamp(failure.get("submitted")),
                        kind=failure.get("kind") if isinstance(failure.get("kind"), str) and failure.get("kind") in FAILURE_KINDS else "unknown",
                        classification="infrastructure_failure",
                    )
                )
        for review in record.get("evidence") or []:
            if not isinstance(review, dict):
                continue
            route = review.get("route")
            attempts = route.get("attempts") if isinstance(route, dict) and route.get("status") == "present" else None
            if not isinstance(attempts, list):
                continue
            for index, attempt in enumerate(attempts):
                if not isinstance(attempt, dict) or attempt.get("outcome") != "failed":
                    continue
                failures.append(
                    dict(
                        repo=key[0],
                        number=key[1],
                        reviewer=_safe_actor(review.get("actor")) or "unknown",
                        head=review.get("head").lower() if _valid_sha(review.get("head")) else None,
                        source_id=_safe_id(review.get("id")),
                        attempt=index,
                        submitted=_safe_timestamp(review.get("submitted")),
                        kind="provider_attempt_failed",
                        failure_category=attempt.get("failure_category")
                        if isinstance(attempt.get("failure_category"), str)
                        and attempt.get("failure_category") in FAILURE_CATEGORIES
                        else "unknown",
                        http_status=attempt.get("http_status")
                        if isinstance(attempt.get("http_status"), int)
                        and not isinstance(attempt.get("http_status"), bool)
                        and 100 <= attempt.get("http_status") <= 599
                        else None,
                        exit_code=attempt.get("exit_code")
                        if isinstance(attempt.get("exit_code"), int)
                        and not isinstance(attempt.get("exit_code"), bool)
                        and -255 <= attempt.get("exit_code") <= 255
                        else None,
                        classification="infrastructure_failure",
                    )
                )

    if source_conflicts:
        findings = [
            finding
            for finding in findings
            if (finding["repo"], finding["number"], finding["finding_id"]) not in source_conflicts
        ]
        invalid_findings.extend(
            {
                "repo": repo,
                "number": number,
                "finding_id": finding_id,
                "reason": "conflicting_finding_id",
            }
            for repo, number, finding_id in sorted(source_conflicts)
        )

    for key, record in unique_records.items():
        valid_for_record = [
            finding
            for finding in findings_by_record.get(key, [])
            if (finding["repo"], finding["number"], finding["finding_id"]) not in source_conflicts
        ]
        rows, event_coverage = _reconcile_coverage(record, valid_for_record, key[0], key[1])
        coverage_rows.extend(rows)
        coverage_by_event[key] = event_coverage

    by_id = {
        (finding["repo"], finding["number"], finding["finding_id"]): finding
        for finding in findings
    }
    findings_by_pr: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for finding in findings:
        findings_by_pr.setdefault((finding["repo"], finding["number"]), []).append(finding)
    for finding in findings:
        pr_key = (finding["repo"], finding["number"])
        target_key = (*pr_key, finding["related_finding"]) if finding.get("related_finding") else None
        target = by_id.get(target_key) if target_key else None
        result, status, reason = _relation_result(
            finding,
            target,
            histories.get(pr_key, []),
            coverage_by_event.get(pr_key, {}),
            findings_by_pr.get(pr_key, []),
        )
        finding["relationship"] = result
        finding["relationship_status"] = status
        finding["relationship_reason"] = reason
        finding["classification_source"] = "reviewer_asserted" if finding.get("relationship_claim") else "none"

    exact_groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for finding in findings:
        pr_key = (finding["repo"], finding["number"])
        if not _coverage_eligible(finding, coverage_by_event.get(pr_key, {})):
            continue
        location = _location(finding)
        key = (
            finding["repo"],
            finding["number"],
            finding["reviewer"],
            finding["head"],
            *location,
            finding["severity"],
            finding["category"],
            finding["evidence_digest"],
        )
        exact_groups.setdefault(key, []).append(finding)

    clusters = []
    for members in exact_groups.values():
        if len(members) < 2:
            continue
        members.sort(
            key=lambda row: (
                _timestamp_instant(row["submitted"]) or datetime.min.replace(tzinfo=timezone.utc),
                _scope(row)[0] or "",
                row["round"] or 0,
                row["index"],
                row["finding_id"],
            )
        )
        cluster_id = "dup-" + hashlib.sha256("|".join(row["finding_id"] for row in members).encode()).hexdigest()[:12]
        refs = [_event_ref(member) for member in members]
        clusters.append(dict(cluster_id=cluster_id, kind="exact_duplicate", members=refs, count=len(members)))
        for member in members:
            member["cluster_id"] = cluster_id
            if member is not members[0]:
                member["duplicate_of"] = refs[0]["finding_id"]
                member["relationship"] = "duplicate"
                member["relationship_status"] = "deterministic"
                member["relationship_reason"] = "Exact same revision, location, severity, category, and evidence digest."
        duplicate_observations += len(members) - 1

    for finding in findings:
        finding.setdefault("cluster_id", None)
        finding.setdefault("duplicate_of", None)
        finding.pop("relationship_claim", None)

    by_relationship = {
        name: sum(finding["relationship"] == name for finding in findings)
        for name in sorted(RELATIONSHIPS | {"new", "duplicate"})
    }
    by_severity = {name: sum(finding["severity"] == name for finding in findings) for name in sorted(SEVERITIES)}
    by_category = {name: sum(finding["category"] == name for finding in findings) for name in sorted(CATEGORIES)}
    coverage_counts = {
        name: sum(row["status"] == name for row in coverage_rows)
        for name in ("present", "missing", "invalid", "excluded", "inline_only", "unknown")
    }
    coverage_prs = {(row["repo"], row["number"]) for row in coverage_rows}
    prs_without_coverage = [
        f"{repo}#{number}"
        for repo, number in sorted(set(unique_records) - coverage_prs)
    ]
    coverage_incomplete = bool(
        coverage_counts["missing"]
        or coverage_counts["invalid"]
        or coverage_counts["inline_only"]
        or coverage_counts["unknown"]
        or any(row["invalid_count"] for row in coverage_rows)
        or any(row["review_coverage"] == "INCOMPLETE" for row in coverage_rows)
        or invalid_findings
        or prs_without_coverage
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "record_kind": "review_finding_report",
        "source": "review-evidence.py",
        "summary": {
            "prs": len(unique_records),
            "finding_observations": len(findings),
            "exact_duplicate_observations": duplicate_observations,
            "duplicate_clusters": len(clusters),
            "unknown_relationships": by_relationship["unknown"],
            "infrastructure_failures": len(failures),
            "by_relationship": by_relationship,
            "by_severity": by_severity,
            "by_category": by_category,
            "duplicate_pr_snapshots_removed": duplicate_snapshots,
        },
        "coverage": {
            "status": "incomplete" if coverage_incomplete else "complete" if coverage_rows else "unknown",
            "marker_events": len(coverage_rows),
            "prs_without_coverage": prs_without_coverage,
            "by_status": coverage_counts,
            "limitations": [
                "Reviewer-attributed relationship labels are not independent ground truth.",
                "Native reviewer comments are inline-only; non-inline review text is not emitted or classified.",
                "Legacy reviews without a structured findings marker have unknown finding coverage.",
            ],
        },
        "findings": findings,
        "duplicate_clusters": clusters,
        "infrastructure_failures": failures,
        "finding_coverage": coverage_rows,
        "invalid_findings": invalid_findings,
        "incomplete": coverage_incomplete,
    }


def _markdown_cell(value: Any) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ")
    text = escape(text, quote=False).replace("\\", r"\\")
    for character in ("|", "`", "[", "]", "(", ")"):
        text = text.replace(character, "\\" + character)
    return text


def _markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# Review finding report",
        "",
        f"- PRs: {summary['prs']}",
        f"- Finding observations: {summary['finding_observations']}",
        f"- Exact duplicate observations: {summary['exact_duplicate_observations']}",
        f"- Infrastructure failures: {summary['infrastructure_failures']}",
        f"- Finding coverage: {report['coverage']['status']}",
        "",
        "| PR | Reviewer | Revision | Location | Severity | Category | Relationship | Evidence digest |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for finding in report["findings"]:
        location = f"{finding['path']}:{finding['start_line']}-{finding['line']}" if finding["start_line"] else f"{finding['path']}:{finding['line']}"
        revision = finding["head"][:12] if finding["head"] else "unknown"
        lines.append(
            f"| {_markdown_cell(finding['repo'])}#{_markdown_cell(finding['number'])} | "
            f"{_markdown_cell(finding['reviewer'])} | {_markdown_cell(revision)} | "
            f"{_markdown_cell(location)} | {_markdown_cell(finding['severity'])} | "
            f"{_markdown_cell(finding['category'])} | "
            f"{_markdown_cell(finding['relationship'])} ({_markdown_cell(finding['relationship_status'])}) | "
            f"`{_markdown_cell(finding['evidence_digest'][:12])}` |"
        )
    lines.extend(
        [
            "",
            "Relationship classes are reviewer-attributed; ambiguous or unsupported matches remain `unknown`.",
            "",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="review-evidence.py JSON or JSONL file")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    args = parser.parse_args(argv)
    try:
        report = analyze(_load_records(args.input))
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        print(f"review-findings: {exc}", file=sys.stderr)
        return 2
    if args.format == "markdown":
        sys.stdout.write(_markdown(report))
    else:
        json.dump(report, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
