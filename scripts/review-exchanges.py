#!/usr/bin/env python3
"""Count revision-backed correction exchanges from review-evidence.py JSON."""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCHEMA_VERSION = 1
COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
CLEAN_STATES = {"APPROVED", "APPROVE"}
BLOCKING_STATES = {
    "CHANGES_REQUESTED",
    "CHANGES-REQUESTED",
    "NEEDS_CHANGES",
    "NEEDS-CHANGES",
    "REQUEST_CHANGES",
}
COMMENT_STATES = {"COMMENTED", "COMMENT"}
NON_CLEARING_APPROVALS = frozenset({"incomplete_review_coverage", "policy_only_review"})


def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _valid_commit_sha(value: Any) -> bool:
    return isinstance(value, str) and COMMIT_SHA_RE.fullmatch(value) is not None


def _event_identity(source: str, event_id: Any) -> tuple[str, str, str] | None:
    if isinstance(event_id, (str, int)) and not isinstance(event_id, bool) and str(event_id):
        return source, type(event_id).__name__, str(event_id)
    return None


def _decision(state: Any) -> str:
    if not isinstance(state, str):
        return "unknown"
    normalized = state.strip().upper().replace(" ", "_")
    if normalized in CLEAN_STATES:
        return "clean"
    if normalized in BLOCKING_STATES:
        return "changes_requested"
    if normalized in COMMENT_STATES:
        return "commented"
    if normalized == "DISMISSED":
        return "dismissed"
    return "unknown"


def _scope_status(row: dict[str, Any], record: dict[str, Any], actor: str, *, require_scope=False) -> str:
    if require_scope:
        return "verified" if row.get("scope_verified") is True else "unknown"
    if actor != "custom":
        return "verified"
    base_ref = record.get("baseRef")
    base_sha = record.get("baseSha")
    row_ref = row.get("base")
    row_sha = row.get("baseSha")
    reconstruction = record.get("reconstruction")
    if record.get("merged") is True:
        if not isinstance(reconstruction, dict) or reconstruction.get("merged") is not True:
            return "unknown"
        at_merge = reconstruction.get("atMerge")
        if not isinstance(at_merge, dict):
            return "unknown"
        matching_evidence = [
            evidence
            for evidence in at_merge.get("finalRevision") or []
            if (
                isinstance(evidence, dict)
                and evidence.get("source") == row.get("source")
                and str(evidence.get("id")) == str(row.get("id"))
                and evidence.get("actor") == actor
            )
        ]
        if matching_evidence:
            current_values = [evidence.get("current") for evidence in matching_evidence]
            if any(value is True for value in current_values) and any(
                value is False for value in current_values
            ):
                return "conflict"
            if all(value is True for value in current_values):
                return "verified"
            if all(value is False for value in current_values):
                return "out_of_scope"
            return "unknown"
        missing = reconstruction.get("missing")
        if not isinstance(missing, list) or "merge_base_unverified" in missing:
            return "unknown"
        merge_base_sha = record.get("mergeBaseSha")
        if (
            isinstance(row_ref, str)
            and row_ref
            and _valid_commit_sha(row_sha)
            and isinstance(base_ref, str)
            and base_ref
            and _valid_commit_sha(merge_base_sha)
        ):
            return (
                "verified"
                if (row_ref, row_sha.lower()) == (base_ref, merge_base_sha.lower())
                else "out_of_scope"
            )
        return "unknown"
    if isinstance(row_ref, str) and row_ref and _valid_commit_sha(row_sha):
        if not isinstance(base_ref, str) or not base_ref or not _valid_commit_sha(base_sha):
            return "unknown"
        return "verified" if (row_ref, row_sha.lower()) == (base_ref, base_sha.lower()) else "out_of_scope"
    # delivery-baseline v1 retains only this derived flag. It can establish current
    # coverage, but cannot establish the base scope of an older custom review.
    if (
        row.get("current") is True
        and isinstance(base_ref, str)
        and base_ref
        and _valid_commit_sha(base_sha)
    ):
        return "verified"
    return "unknown"


def _event(
    row: dict[str, Any],
    *,
    source: str,
    record: dict[str, Any],
    kind: str = "review",
    require_scope: bool = False,
) -> dict[str, Any] | None:
    actor = row.get("actor")
    if not isinstance(actor, str) or not actor:
        return None

    unknown_reason = None
    scope_conflict = False
    if kind == "failure":
        decision = "failure"
        scope_status = "verified"
    elif kind == "dismissed":
        decision = "dismissed"
        scope_status = _scope_status(row, record, actor, require_scope=require_scope)
        scope_conflict = scope_status == "conflict"
        unknown_reason = "dismissed_review_state_unknown"
    else:
        if row.get("advisory") is True:
            return None
        if row.get("benchmark") is True:
            return None
        decision = _decision(row.get("state"))
        scope_status = _scope_status(row, record, actor, require_scope=require_scope)
        scope_conflict = scope_status == "conflict"
        unknown_reason = None
        if actor == "custom" and row.get("benchmark") is None and scope_status != "out_of_scope":
            scope_status = "unknown"
            unknown_reason = "benchmark_status_unknown"
        if decision == "clean":
            coverage = row.get("coverage")
            if coverage is not None and str(coverage).upper() != "COMPLETE":
                decision = "unknown"
                unknown_reason = "incomplete_review_coverage"
            elif row.get("kind") == "trust-boundary":
                decision = "unknown"
                unknown_reason = "policy_only_review"

    raw_head = row.get("head")
    head = raw_head.lower() if _valid_commit_sha(raw_head) else None
    if head is None:
        if scope_status != "out_of_scope":
            scope_status = "unknown"
            unknown_reason = "missing_review_head" if raw_head in (None, "") else "invalid_review_head"
    elif scope_status == "unknown" and unknown_reason is None:
        unknown_reason = "review_scope_unverified"
    return {
        "source": source,
        "id": row.get("id"),
        "actor": actor,
        "head": head,
        **({"revision": (head, row.get("base"), row.get("baseSha"))} if require_scope else {}),
        "submitted": row.get("submitted") if isinstance(row.get("submitted"), str) else None,
        "_at": _timestamp(row.get("submitted")),
        "decision": decision,
        "scope_status": scope_status,
        "unknown_reason": unknown_reason,
        "route": row.get("route"),
        "failed_attempts": row.get("failed_attempts"),
        "failure_category": row.get("failure_category") if require_scope and kind == "failure" else None,
        "declared_round": row.get("round"),
        "_scope_conflict": scope_conflict or (require_scope and row.get("retained_conflict") is True),
    }


def _failure_source(row, require_scope):
    if not require_scope:
        return "failure"
    return "comment" if row.get("actor") == "custom" else "review"


def _record_events(record: dict[str, Any], *, require_scope=False) -> tuple[list[dict[str, Any]], dict[str, int]]:
    counts = {
        "advisory_excluded": 0,
        "benchmark_excluded": 0,
        "out_of_scope": 0,
        "unattributed": 0,
    }
    events: list[dict[str, Any]] = []

    eligibility_by_id: dict[tuple[str, str, str], list[tuple[str, bool]]] = {}
    raw_rows: list[tuple[dict[str, Any], str, str]] = []
    for row in record.get("evidence") or []:
        if isinstance(row, dict):
            raw_rows.append((row, str(row.get("source") or "review"), "review"))
    for row in record.get("failures") or []:
        if isinstance(row, dict):
            raw_rows.append((row, _failure_source(row, require_scope), "failure"))
    for row in record.get("dismissedReviews") or []:
        if isinstance(row, dict):
            raw_rows.append((row, "review", "dismissed"))

    for row, source, kind in raw_rows:
        actor = row.get("actor")
        identity = _event_identity(source, row.get("id"))
        if identity is None or not isinstance(actor, str) or not actor:
            continue
        excluded = False
        if kind == "review":
            excluded = (
                row.get("advisory") is True
                or row.get("benchmark") is True
                or _scope_status(row, record, actor, require_scope=require_scope) == "out_of_scope"
            )
        elif kind == "dismissed":
            excluded = _scope_status(row, record, actor, require_scope=require_scope) == "out_of_scope"
        eligibility_by_id.setdefault(identity, []).append((actor, excluded))

    disputed_eligible_ids: set[tuple[str, str, str, str]] = set()
    for identity, copies in eligibility_by_id.items():
        if any(excluded for _, excluded in copies) and any(not excluded for _, excluded in copies):
            disputed_eligible_ids.update(
                (*identity, actor) for actor, excluded in copies if not excluded
            )

    def append_event(event: dict[str, Any]) -> None:
        identity = _event_identity(event["source"], event.get("id"))
        scope_conflict = event.pop("_scope_conflict", False)
        if scope_conflict or (
            identity is not None and (*identity, event["actor"]) in disputed_eligible_ids
        ):
            event["_eligibility_conflict"] = True
        events.append(event)

    for row in record.get("evidence") or []:
        if not isinstance(row, dict):
            counts["unattributed"] += 1
            continue
        if row.get("advisory") is True:
            counts["advisory_excluded"] += 1
            continue
        if row.get("benchmark") is True:
            counts["benchmark_excluded"] += 1
            continue
        ev = _event(row, source=str(row.get("source") or "review"), record=record, require_scope=require_scope)
        if ev is None:
            counts["unattributed"] += 1
            continue
        if ev["scope_status"] == "out_of_scope":
            counts["out_of_scope"] += 1
            continue
        append_event(ev)

    for row in record.get("failures") or []:
        if not isinstance(row, dict):
            counts["unattributed"] += 1
            continue
        ev = _event(row, source=_failure_source(row, require_scope), record=record,
                    kind="failure", require_scope=require_scope)
        if ev is None:
            counts["unattributed"] += 1
            continue
        append_event(ev)

    for row in record.get("dismissedReviews") or []:
        if not isinstance(row, dict):
            counts["unattributed"] += 1
            continue
        ev = _event(row, source="review", record=record, kind="dismissed", require_scope=require_scope)
        if ev is None:
            counts["unattributed"] += 1
            continue
        if ev["scope_status"] == "out_of_scope":
            counts["out_of_scope"] += 1
            continue
        append_event(ev)
    return events, counts


def _event_fingerprint(event: dict[str, Any]) -> str:
    return json.dumps(
        {key: value for key, value in event.items() if key != "_at"},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _dedupe_events(
    events: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[tuple[str, int, str], int], set[tuple[str, int, str]], int, int]:
    selected: dict[tuple[Any, ...], dict[str, Any]] = {}
    conflicts: set[tuple[Any, ...]] = set()
    duplicates_by_pair: dict[tuple[str, int, str], int] = {}
    conflict_pairs: set[tuple[str, int, str]] = set()
    duplicates = 0
    conflict_count = 0

    for event in events:
        pair = (event["_repo"], event["_number"], event["actor"])
        event_id = event.get("id")
        identity = _event_identity(event["source"], event_id)
        if identity is not None:
            key = identity
        else:
            # The producer normally supplies stable review/comment IDs. Exact
            # id-less replays can still be collapsed, but remain visible as unknown.
            key = ("idless", event["source"], _event_fingerprint(event))
            event["unknown_reason"] = event["unknown_reason"] or "missing_event_id"
            event["scope_status"] = "unknown"
        if event.pop("_eligibility_conflict", False):
            if key not in conflicts:
                conflicts.add(key)
                selected.pop(key, None)
                conflict_count += 1
            conflict_pairs.add(pair)
            continue
        if key in conflicts:
            conflict_pairs.add(pair)
            continue
        previous = selected.get(key)
        if previous is None:
            selected[key] = event
            continue
        if _event_fingerprint(previous) == _event_fingerprint(event):
            duplicates += 1
            duplicates_by_pair[pair] = duplicates_by_pair.get(pair, 0) + 1
            continue

        conflicts.add(key)
        selected.pop(key, None)
        conflict_count += 1
        conflict_pairs.add((previous["_repo"], previous["_number"], previous["actor"]))
        conflict_pairs.add(pair)

    return (
        list(selected.values()),
        duplicates_by_pair,
        conflict_pairs,
        duplicates,
        conflict_count,
    )


def _sort_events(events: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
    valid = [event["_at"] for event in events if event["_at"] is not None]
    missing = len(valid) != len(events)
    ordered = sorted(
        events,
        key=lambda event: (
            event["_at"] is None,
            event["_at"] or datetime.max.replace(tzinfo=timezone.utc),
            event["source"],
            str(event.get("id") or ""),
        ),
    )

    ambiguous_ties = False
    at_time: dict[datetime, set[tuple[Any, ...]]] = {}
    for event in ordered:
        if event["_at"] is None:
            continue
        at_time.setdefault(event["_at"], set()).add(
            (event.get("head"), event.get("decision"), event.get("scope_status"))
        )
    if any(len(shapes) > 1 for shapes in at_time.values()):
        ambiguous_ties = True
    return ordered, bool(missing and len(events) > 1) or ambiguous_ties


def _percentile(values: list[int | float], p: float) -> int | float | None:
    """Use the same linear interpolation convention as delivery-baseline.py."""
    if not values:
        return None
    ordered = sorted(values)
    index = (len(ordered) - 1) * p
    low = math.floor(index)
    high = math.ceil(index)
    result = ordered[low] if low == high else ordered[low] + (ordered[high] - ordered[low]) * (index - low)
    return int(result) if float(result).is_integer() else round(float(result), 6)


def _route_counts(event: dict[str, Any]) -> tuple[int, int, bool]:
    route = event.get("route")
    if isinstance(route, dict) and route.get("status") == "present":
        attempts = route.get("attempts")
        if isinstance(attempts, list):
            if not attempts:
                return 0, 0, True
            failed = 0
            retries = 0
            attempted = 0
            unknown = False
            for attempt in attempts:
                if not isinstance(attempt, dict):
                    unknown = True
                    continue
                outcome = attempt.get("outcome")
                if outcome == "failed":
                    failed += 1
                if outcome in ("failed", "succeeded"):
                    retries += attempted > 0
                    attempted += 1
                elif outcome not in ("skipped", "unknown"):
                    unknown = True
            return failed, retries, unknown or any(
                isinstance(attempt, dict) and attempt.get("outcome") == "unknown"
                for attempt in attempts
            )
        return 0, 0, True
    failed_attempts = event.get("failed_attempts")
    if isinstance(failed_attempts, int) and not isinstance(failed_attempts, bool) and failed_attempts >= 0:
        return failed_attempts, 0, True
    return 0, 0, True


def _terminal(record: dict[str, Any]) -> tuple[str, datetime | None]:
    if record.get("merged") is True:
        return "merged", _timestamp(record.get("mergedAt"))
    if str(record.get("state") or "").lower() == "closed":
        return "closed_unmerged", _timestamp(record.get("closedAt") or record.get("closed_at"))
    if str(record.get("state") or "").lower() == "open":
        return "open", None
    return "unknown", None


def _restore_merge_time_dismissals(
    record: dict[str, Any], events: list[dict[str, Any]]
) -> None:
    """Restore review states that reconstruction proves were active at merge."""
    reconstruction = record.get("reconstruction")
    if not isinstance(reconstruction, dict) or reconstruction.get("merged") is not True:
        return
    at_merge = reconstruction.get("atMerge")
    if not isinstance(at_merge, dict):
        return

    restored: dict[tuple[str, str], dict[str, Any]] = {}
    rows = at_merge.get("finalRevision")
    if isinstance(rows, list):
        for row in rows:
            if isinstance(row, dict) and isinstance(row.get("source"), str):
                restored[(row["source"], str(row.get("id")))] = {
                    "row": row,
                    "verified": row.get("current") is True,
                }
    prior = at_merge.get("priorRevisions")
    if isinstance(prior, list):
        for revision in prior:
            if not isinstance(revision, dict):
                continue
            reviews = revision.get("reviews")
            if not isinstance(reviews, list):
                continue
            for row in reviews:
                if isinstance(row, dict) and isinstance(row.get("source"), str):
                    restored[(row["source"], str(row.get("id")))] = {
                        "row": row,
                        "verified": row.get("actor") != "custom",
                    }

    for event in events:
        if event["decision"] != "dismissed":
            continue
        entry = restored.get((event["source"], str(event.get("id"))))
        if not entry:
            continue
        row = entry["row"]
        if row.get("actor") != event["actor"]:
            continue
        decision = _decision(row.get("state"))
        if decision not in ("clean", "changes_requested", "commented"):
            continue
        if not entry["verified"]:
            continue
        event["decision"] = decision
        event["unknown_reason"] = None


def _analyze_pair(
    repo: str,
    number: int,
    actor: str,
    record: dict[str, Any],
    events: list[dict[str, Any]],
    *,
    duplicate_count: int,
    has_conflict: bool,
    record_counts: dict[str, int],
    require_scope: bool = False,
) -> dict[str, Any]:
    if not require_scope:
        _restore_merge_time_dismissals(record, events)
    ordered, _ = _sort_events(events)
    terminal_state, terminal_at = _terminal(record)
    terminal_time_unknown = terminal_state == "unknown" or (
        terminal_state in ("merged", "closed_unmerged") and terminal_at is None
    ) or (
        terminal_state in ("merged", "closed_unmerged")
        and terminal_at is not None
        and any(event["_at"] is None for event in ordered)
    )

    post_terminal = 0
    if terminal_at is not None:
        kept = []
        for event in ordered:
            if event["_at"] is not None and event["_at"] >= terminal_at:
                post_terminal += 1
            else:
                kept.append(event)
        ordered = kept
    ordered, sequence_ambiguous = _sort_events(ordered)

    review_events = [event for event in ordered if event["decision"] != "failure"]
    review_rounds = len(review_events)
    failed_review_attempts = sum(1 for event in ordered if event["decision"] == "failure")
    failure_categories = {}
    if require_scope:
        for event in ordered:
            if event["decision"] == "failure":
                category = event["failure_category"] or "unknown"
                failure_categories[category] = failure_categories.get(category, 0) + 1
    failed_provider_attempts = 0
    provider_retries = 0
    route_counts_unknown = not any(event["decision"] != "dismissed" for event in ordered)
    declared_rounds = set()
    for event in ordered:
        if event["decision"] == "dismissed":
            continue
        if event.get("declared_round") is not None:
            if isinstance(event["declared_round"], int) and not isinstance(event["declared_round"], bool):
                declared_rounds.add(event["declared_round"])
        failed, retries, unknown = _route_counts(event)
        failed_provider_attempts += failed
        provider_retries += retries
        route_counts_unknown = route_counts_unknown or unknown

    first = ordered[0] if ordered else None
    first_pass_prefix = (
        [
            event for event in ordered
            if event["_at"] is None
            or first["_at"] is None
            or event["_at"] <= first["_at"]
        ]
        if first
        else []
    )
    _, first_pass_ambiguous = _sort_events(first_pass_prefix)
    first_pass_clean: bool | None
    if has_conflict or first_pass_ambiguous or first is None or terminal_time_unknown:
        first_pass_clean = None
    elif (
        first["scope_status"] != "verified"
        or first["decision"] in ("unknown", "failure", "dismissed")
    ):
        first_pass_clean = None
    else:
        first_pass_clean = first["decision"] == "clean"

    known_cleans = [
        event for event in ordered
        if event["decision"] == "clean" and event["scope_status"] == "verified"
    ]
    unknown_events = [
        event for event in ordered
        if event["scope_status"] != "verified"
        or event["decision"] in ("unknown", "dismissed")
    ]
    candidate = known_cleans[0] if known_cleans else None
    clean_prefix = (
        [
            event for event in ordered
            if event["_at"] is None
            or candidate["_at"] is None
            or event["_at"] <= candidate["_at"]
        ]
        if candidate
        else []
    )
    _, clean_history_ambiguous = _sort_events(clean_prefix)
    exchange_history_ambiguous = clean_history_ambiguous if candidate else sequence_ambiguous
    unknown_before_clean = bool(
        candidate
        and any(
            event is not candidate
            and (
                event["_at"] is None
                or candidate["_at"] is None
                or event["_at"] <= candidate["_at"]
            )
            for event in unknown_events
        )
    )
    clean_history_complete = bool(
        candidate
        and not has_conflict
        and not clean_history_ambiguous
        and not unknown_before_clean
        and not terminal_time_unknown
    )
    round_outcomes: list[str] = []
    first_clean_round: int | None = None
    first_unknown_round: int | None = None
    clean_seen = False
    unknown_seen = has_conflict or terminal_time_unknown
    if unknown_seen and review_events:
        first_unknown_round = 1
    for round_number, event in enumerate(review_events, start=1):
        if clean_seen:
            round_outcomes.append("clean")
            continue
        prefix = [
            prior for prior in ordered
            if prior["_at"] is None
            or event["_at"] is None
            or prior["_at"] <= event["_at"]
        ]
        _, prefix_ambiguous = _sort_events(prefix)
        if (
            prefix_ambiguous
            or event["scope_status"] != "verified"
            or event["decision"] in ("unknown", "dismissed")
        ):
            unknown_seen = True
            if first_unknown_round is None:
                first_unknown_round = round_number
        if unknown_seen:
            round_outcomes.append("unknown")
        elif event["decision"] == "clean":
            if event is candidate and clean_history_complete:
                first_clean_round = round_number
                clean_seen = True
                round_outcomes.append("clean")
            else:
                unknown_seen = True
                first_unknown_round = first_unknown_round or round_number
                round_outcomes.append("unknown")
        else:
            round_outcomes.append("not_clean")

    no_assessment = require_scope and review_rounds == 0
    if terminal_time_unknown or no_assessment:
        eventual_clean: bool | None = None
    elif candidate and clean_history_complete:
        eventual_clean = True
    elif candidate:
        eventual_clean = None
    elif unknown_events or has_conflict or terminal_state in ("open", "unknown"):
        eventual_clean = None
    else:
        eventual_clean = False

    exchange_count = 0
    repeats_without_fixes = 0
    pending_head: str | None = None
    latest_blocking_head: str | None = None
    revised_since_blocking: set[str] = set()
    seen_heads: set[str] = set()
    accepted_revision = False
    unknown_before_stop = False
    stop_at = candidate
    for event in ordered:
        if stop_at is not None and event is not stop_at and (
            event["_at"] is None
            or stop_at["_at"] is None
            or event["_at"] > stop_at["_at"]
        ):
            break
        if event is stop_at and stop_at is None:
            break
        if event["decision"] == "failure":
            continue
        if (
            event["scope_status"] != "verified"
            or event["decision"] in ("unknown", "dismissed")
        ):
            unknown_before_stop = True
            continue
        if event["decision"] not in ("clean", "changes_requested", "commented"):
            continue

        head = event.get("head")
        if pending_head is not None:
            if not head:
                unknown_before_stop = True
            elif head == pending_head or head in seen_heads:
                repeats_without_fixes += 1
            else:
                exchange_count += 1
                revised_since_blocking.add(head)
        if event["decision"] == "clean":
            accepted_revision = bool(
                latest_blocking_head
                and head
                and head != latest_blocking_head
                and head in revised_since_blocking
            )
            break
        if event["decision"] == "changes_requested":
            pending_head = head
            latest_blocking_head = head
            revised_since_blocking.clear()
        elif event["decision"] == "commented" and pending_head is not None:
            pending_head = head
        if head:
            seen_heads.add(head)

    if no_assessment or has_conflict or exchange_history_ambiguous or unknown_before_stop:
        exchange_value: int | None = None
        exchange_status = "unknown"
        repeats_value: int | None = None
    elif eventual_clean is True:
        exchange_value = exchange_count
        exchange_status = "complete"
        repeats_value = repeats_without_fixes
    elif eventual_clean is False:
        exchange_value = exchange_count
        exchange_status = "lower_bound"
        repeats_value = repeats_without_fixes
    elif terminal_state == "open":
        exchange_value = exchange_count
        exchange_status = "censored_lower_bound"
        repeats_value = repeats_without_fixes
    else:
        exchange_value = None
        exchange_status = "unknown"
        repeats_value = repeats_without_fixes

    if eventual_clean is True and clean_history_complete:
        if accepted_revision:
            resolution_status = "reviewer_accepted_new_revision"
        elif pending_head is not None:
            resolution_status = "clean_without_new_revision"
        else:
            resolution_status = "no_correction_requested"
    elif eventual_clean is True:
        resolution_status = "unknown"
    elif eventual_clean is False:
        resolution_status = "unresolved"
    else:
        resolution_status = "unknown"

    first_event_at = first.get("_at") if first else None
    elapsed_seconds = None
    if (
        candidate
        and clean_history_complete
        and first_event_at is not None
        and candidate.get("_at") is not None
    ):
        elapsed_seconds = max(0, int((candidate["_at"] - first_event_at).total_seconds()))
    if terminal_time_unknown:
        elapsed_seconds = None

    reconstruction = record.get("reconstruction")
    final_head = record.get("head")
    if isinstance(reconstruction, dict) and reconstruction.get("merged") is True:
        final_head = reconstruction.get("finalHead") or final_head
    final_revision = record.get("observation_final_revision") if require_scope else None
    if require_scope:
        final_head = final_revision[0] if final_revision is not None else None
    if not isinstance(final_head, str) or not final_head:
        final_head = None

    def matches_final(event):
        if not final_head or event.get("head") != final_head:
            return False
        if require_scope:
            revision = event["revision"]
            # A head-only result is ambiguous at this cutoff; a known different base is historical.
            return all(actual is None or expected is None or actual == expected
                       for actual, expected in zip(revision[1:], final_revision[1:]))
        return True

    final_candidates = [event for event in ordered if matches_final(event)]
    last_verified_decision = next((
        event for event in reversed(final_candidates)
        if event["scope_status"] == "verified" and event["decision"] in ("clean", "changes_requested")
    ), None)
    if last_verified_decision and last_verified_decision["decision"] == "changes_requested":
        # Preserve a known blocker through a specifically non-clearing approval on the same head.
        final_candidates = [event for event in final_candidates
                            if event["unknown_reason"] not in NON_CLEARING_APPROVALS]
    final_rows = [
        event for event in final_candidates
        if event["decision"] in ("clean", "changes_requested", "unknown")
    ]
    final_unknown = [
        event for event in final_candidates
        if event["scope_status"] != "verified" or event["decision"] == "unknown"
    ]
    latest_final_at = final_rows[-1]["_at"] if final_rows else None
    headless_unknown = any(
        event.get("head") is None
        and event["decision"] != "failure"
        and (
            event["_at"] is None
            or latest_final_at is None
            or event["_at"] >= latest_final_at
        )
        for event in ordered
    )
    if terminal_time_unknown or has_conflict or not final_head or (require_scope and None in final_revision[1:]):
        final_coverage = "unknown"
    elif any(
        event["decision"] == "dismissed" and matches_final(event)
        for event in ordered
    ):
        # Evidence retains the review's original submitted_at, not its dismissal
        # time, so the dismissal cannot safely be ordered against later reviews.
        final_coverage = "unknown"
    elif headless_unknown:
        final_coverage = "unknown"
    elif final_unknown and (
        not final_rows
        or any(
            event["_at"] is None
            or final_rows[-1]["_at"] is None
            or event["_at"] >= final_rows[-1]["_at"]
            for event in final_unknown
        )
    ):
        final_coverage = "unknown"
    elif final_rows:
        final_sorted, final_ambiguous = _sort_events(final_rows)
        if final_ambiguous:
            final_coverage = "unknown"
        else:
            latest_decision = final_sorted[-1]["decision"]
            if latest_decision == "clean":
                final_coverage = "covered"
            elif latest_decision == "changes_requested":
                final_coverage = "needs_changes"
            else:
                final_coverage = "unknown"
    elif unknown_events:
        final_coverage = "unknown"
    elif candidate and not matches_final(candidate):
        final_coverage = "invalidated_by_revision"
    elif any(
        matches_final(event) and event["decision"] == "commented"
        for event in ordered
    ):
        final_coverage = "not_clean"
    else:
        final_coverage = "unknown"

    if eventual_clean is True:
        outcome = "clean_observed"
    elif terminal_state == "open" and not (
        unknown_events or has_conflict or sequence_ambiguous
    ):
        outcome = "censored"
    elif eventual_clean is None:
        outcome = "unknown"
    elif terminal_state == "closed_unmerged":
        outcome = "closed_before_clean"
    elif terminal_state == "merged":
        outcome = "closed_before_clean"
    else:
        outcome = "unresolved"

    def public_ref(event: dict[str, Any] | None) -> dict[str, Any] | None:
        if event is None:
            return None
        return {
            "source": event["source"],
            "id": event.get("id"),
            "head": event.get("head"),
            "submitted": event.get("submitted"),
        }

    scope_base_ref = record.get("baseRef")
    scope_base_sha = record.get("baseSha")
    if actor == "custom" and record.get("merged") is True:
        verified_merge_scope = any(
            event["decision"] != "failure" and event["scope_status"] == "verified"
            for event in ordered
        )
        merge_base_sha = record.get("mergeBaseSha")
        scope_base_sha = (
            merge_base_sha
            if verified_merge_scope and isinstance(merge_base_sha, str) and merge_base_sha
            else None
        )

    return {
        "repo": repo,
        "number": number,
        "reviewer": actor,
        "scope": {"base_ref": scope_base_ref, "base_sha": scope_base_sha},
        "observed_start_at": first.get("submitted") if first else None,
        "first_pass_clean": first_pass_clean,
        "first_pass_outcome": first.get("decision") if first else "not_observed",
        "eventual_clean": eventual_clean,
        "first_clean": public_ref(candidate) if clean_history_complete else None,
        "first_clean_candidate": public_ref(candidate) if candidate and not clean_history_complete else None,
        "first_clean_history_status": (
            "complete" if clean_history_complete else "incomplete" if candidate else "not_observed"
        ),
        "first_clean_round": first_clean_round,
        "first_unknown_round": first_unknown_round,
        "_round_outcomes": round_outcomes,
        "correction_exchange_count": exchange_value,
        "exchange_count_status": exchange_status,
        "repeat_without_fixes": repeats_value,
        "accepted_resolution": resolution_status,
        "review_rounds_observed": review_rounds,
        "declared_rounds": sorted(declared_rounds) if all(isinstance(x, int) for x in declared_rounds) else [],
        "failed_review_attempts": failed_review_attempts,
        **({"failure_categories": failure_categories} if require_scope else {}),
        "failed_provider_attempts": failed_provider_attempts,
        "provider_retry_attempts": provider_retries,
        "provider_retry_status": "unknown" if route_counts_unknown else "observed",
        "censored": terminal_state == "open" and eventual_clean is not True,
        "closed_before_clean": outcome == "closed_before_clean",
        "terminal_state": terminal_state,
        "outcome": outcome,
        "final_coverage": final_coverage,
        "elapsed_from_first_recorded_event_to_clean_seconds": elapsed_seconds,
        "elapsed_status": "observed" if elapsed_seconds is not None else "unknown",
        "cost_usd": None,
        "cost_status": "unknown",
        "cap_reached": None,
        "cap_status": "not_recorded",
        "duplicate_evidence_removed": duplicate_count,
        "conflicting_duplicate_evidence": has_conflict,
        "post_terminal_events_excluded": post_terminal,
        "evidence_gaps": sorted(
            set(
                ([event["unknown_reason"] for event in unknown_events if event.get("unknown_reason")])
                + (["conflicting_duplicate_ids"] if has_conflict else [])
                + (["ambiguous_review_order"] if sequence_ambiguous else [])
                + (["closed_at_unavailable"] if terminal_time_unknown else [])
                + (["unattributed_record_events"] if record_counts["unattributed"] else [])
            )
        ),
    }


def _validate_record(record: Any, *, require_scope=False) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise ValueError("Each evidence record must be a JSON object.")
    repo = record.get("repo")
    number = record.get("number")
    head = record.get("head")
    if not isinstance(repo, str) or not repo or not isinstance(number, int) or isinstance(number, bool) or number < 1:
        raise ValueError("Evidence record must include a repository and positive PR number.")
    if not _valid_commit_sha(head) and not (require_scope and head is None):
        raise ValueError(f"{repo}#{number} must include a full 40-character current commit SHA.")
    record["head"] = head.lower() if head is not None else None
    for key in ("evidence", "failures", "dismissedReviews"):
        if key in record and not isinstance(record[key], list):
            raise ValueError(f"{repo}#{number} field {key} must be a list.")
    if not isinstance(record.get("evidence"), list):
        raise ValueError(f"{repo}#{number} must include the evidence list from review-evidence.py.")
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
        rows = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line))
            except (json.JSONDecodeError, RecursionError) as exc:
                raise ValueError(f"Invalid JSON or JSONL at line {line_number}.") from exc
        parsed = rows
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


def analyze(records: list[dict[str, Any]], *, require_scope=False) -> dict[str, Any]:
    unique_records: dict[tuple[str, int], dict[str, Any]] = {}
    record_fingerprints: dict[tuple[str, int], str] = {}
    duplicate_record_snapshots = 0
    for raw_record in records:
        record = _validate_record(raw_record, require_scope=require_scope)
        key = (record["repo"], record["number"])
        fingerprint = json.dumps(record, sort_keys=True, separators=(",", ":"))
        if key in record_fingerprints:
            if record_fingerprints[key] != fingerprint:
                raise ValueError(
                    f"Multiple snapshots for {key[0]}#{key[1]} differ; provide one reconciled evidence snapshot."
                )
            duplicate_record_snapshots += 1
            continue
        record_fingerprints[key] = fingerprint
        unique_records[key] = record
    records = list(unique_records.values())

    grouped: dict[tuple[str, int, str], list[dict[str, Any]]] = {}
    per_pair_duplicates: dict[tuple[str, int, str], int] = {}
    conflict_pairs: set[tuple[str, int, str]] = set()
    record_counts_total = {
        "advisory_excluded": 0,
        "benchmark_excluded": 0,
        "out_of_scope": 0,
        "unattributed": 0,
    }
    duplicate_total = 0
    conflict_total = 0
    invalid_evidence_total = 0
    pr_index: dict[tuple[str, int], dict[str, Any]] = {}
    record_counts_by_pr: dict[tuple[str, int], dict[str, int]] = {}
    raw_events_by_pair: dict[tuple[str, int, str], list[dict[str, Any]]] = {}
    post_terminal_only_pairs = 0
    post_terminal_only_events = 0

    for raw_record in records:
        record = _validate_record(raw_record, require_scope=require_scope)
        repo, number = record["repo"], record["number"]
        pr_index[(repo, number)] = record
        events, counts = _record_events(record, require_scope=require_scope)
        for key, value in counts.items():
            record_counts_total[key] += value
        record_counts_by_pr[(repo, number)] = counts
        invalid_evidence_total += len(record.get("invalid") or [])
        for event in events:
            event["_repo"] = repo
            event["_number"] = number
            key = (repo, number, event["actor"])
            raw_events_by_pair.setdefault(key, []).append(event)
        deduped, duplicates_by_pair, conflicts, duplicates, conflict_count = _dedupe_events(events)
        duplicate_total += duplicates
        conflict_total += conflict_count
        for key, value in duplicates_by_pair.items():
            per_pair_duplicates[key] = per_pair_duplicates.get(key, 0) + value
        conflict_pairs.update(conflicts)
        for event in deduped:
            key = (repo, number, event["actor"])
            grouped.setdefault(key, []).append(event)

    for key in conflict_pairs:
        grouped.setdefault(key, [])

    pairs = []
    for key in sorted(set(grouped) | set(per_pair_duplicates) | conflict_pairs):
        repo, number, actor = key
        record = pr_index[(repo, number)]
        _, terminal_at = _terminal(record)
        raw_events = raw_events_by_pair.get(key, [])
        if terminal_at is not None and raw_events and all(
            event["_at"] is not None and event["_at"] >= terminal_at
            for event in raw_events
        ):
            post_terminal_only_pairs += 1
            post_terminal_only_events += len(raw_events)
            continue
        pairs.append(
            _analyze_pair(
                repo,
                number,
                actor,
                record,
                grouped.get(key, []),
                duplicate_count=per_pair_duplicates.get(key, 0),
                has_conflict=key in conflict_pairs,
                record_counts=record_counts_by_pr[(repo, number)],
                require_scope=require_scope,
            )
        )

    denominator = len(pairs)
    first_known = [pair for pair in pairs if pair["first_pass_clean"] is not None]
    eventual_known = [pair for pair in pairs if pair["eventual_clean"] is not None]
    first_clean_count = sum(pair["first_pass_clean"] is True for pair in pairs)
    eventual_clean_count = sum(pair["eventual_clean"] is True for pair in pairs)
    unresolved = [pair for pair in pairs if pair["eventual_clean"] is False]
    censored = [pair for pair in pairs if pair["censored"]]
    closed_before_clean = [pair for pair in pairs if pair["closed_before_clean"]]
    exchange_values = [
        pair["correction_exchange_count"]
        for pair in pairs
        if pair["eventual_clean"] is True and isinstance(pair["correction_exchange_count"], int)
    ]
    elapsed_values = [
        pair["elapsed_from_first_recorded_event_to_clean_seconds"]
        for pair in pairs
        if isinstance(pair["elapsed_from_first_recorded_event_to_clean_seconds"], int)
    ]
    repeat_values = [
        pair["repeat_without_fixes"]
        for pair in pairs
        if isinstance(pair["repeat_without_fixes"], int)
    ]

    max_round = max((pair["review_rounds_observed"] for pair in pairs), default=0)
    round_progression: dict[str, dict[str, int]] = {}
    for round_number in range(1, max_round + 1):
        clean_by_round = sum(
            pair["first_clean_round"] is not None
            and pair["first_clean_round"] <= round_number
            for pair in pairs
        )
        unknown_by_round = sum(
            pair["first_clean_round"] is None
            and (
                (
                    pair["first_unknown_round"] is not None
                    and pair["first_unknown_round"] <= round_number
                )
                or (
                    pair["eventual_clean"] is None
                    and not pair["censored"]
                    and pair["review_rounds_observed"] == 0
                )
                or (
                    pair["conflicting_duplicate_evidence"]
                    and pair["review_rounds_observed"] == 0
                )
            )
            for pair in pairs
        )
        observed_statuses = [
            pair["_round_outcomes"][round_number - 1]
            for pair in pairs
            if len(pair["_round_outcomes"]) >= round_number
        ]
        round_progression[str(round_number)] = {
            "observed_start_denominator": denominator,
            "reviewers_reaching_round": len(observed_statuses),
            "clean_on_round": sum(pair["first_clean_round"] == round_number for pair in pairs),
            "clean_by_or_before_round": clean_by_round,
            "not_clean_by_round": denominator - clean_by_round - unknown_by_round,
            "unknown_by_round": unknown_by_round,
            "future_clean_after_round": sum(
                pair["first_clean_round"] is not None
                and pair["first_clean_round"] > round_number
                for pair in pairs
            ),
            "censored_without_clean": sum(
                pair["censored"]
                and pair["first_clean_round"] is None
                and pair["review_rounds_observed"] >= round_number
                for pair in pairs
            ),
            "closed_before_clean": sum(
                pair["closed_before_clean"]
                and pair["review_rounds_observed"] >= round_number
                for pair in pairs
            ),
            "observed_unknown_on_round": observed_statuses.count("unknown"),
        }
    unresolved_by_round = {
        "observed_start_denominator": denominator,
        "starts_without_review_result": sum(
            pair["review_rounds_observed"] == 0 for pair in pairs
        ),
        "rounds": round_progression,
    }
    for pair in pairs:
        pair.pop("_round_outcomes", None)

    return {
        "schema_version": SCHEMA_VERSION,
        "record_kind": "review_exchange_report",
        "source": "review-evidence.py",
        "eligibility": {
            "status": "unknown",
            "denominator": "observed PR/reviewer pairs with a non-advisory, non-benchmark review event or recorded failure",
            "limitation": "review-evidence v1 does not expose every assigned or started reviewer, so this is not a complete population denominator",
            "observed_starts": denominator,
        },
        "summary": {
            "prs": len(records),
            "observed_pr_reviewer_starts": denominator,
            "first_pass_clean": {
                "clean": first_clean_count,
                "observed_start_denominator": denominator,
                "known_outcome_denominator": len(first_known),
                "unknown_outcomes": denominator - len(first_known),
                "rate_all_observed": first_clean_count / denominator if denominator else None,
                "rate_known_outcomes": first_clean_count / len(first_known) if first_known else None,
            },
            "eventual_clean": {
                "clean": eventual_clean_count,
                "observed_start_denominator": denominator,
                "known_outcome_denominator": len(eventual_known),
                "unknown_outcomes": denominator - len(eventual_known),
                "rate_all_observed": eventual_clean_count / denominator if denominator else None,
                "rate_known_outcomes": eventual_clean_count / len(eventual_known) if eventual_known else None,
            },
            "unresolved": len(unresolved),
            "censored": len(censored),
            "closed_before_clean": len(closed_before_clean),
            "unknown_outcomes": sum(pair["eventual_clean"] is None for pair in pairs),
            "accepted_revision_resolutions": sum(
                pair["accepted_resolution"] == "reviewer_accepted_new_revision" for pair in pairs
            ),
            "repeat_without_fixes": sum(repeat_values),
            "repeat_without_fixes_known_pairs": len(repeat_values),
            "repeat_without_fixes_unknown_pairs": denominator - len(repeat_values),
            "duplicate_evidence_removed": duplicate_total,
            "duplicate_pr_snapshots_removed": duplicate_record_snapshots,
            "conflicting_duplicate_keys": conflict_total,
            "benchmark_reviews_excluded": record_counts_total["benchmark_excluded"],
            "advisory_reviews_excluded": record_counts_total["advisory_excluded"],
            "out_of_scope_reviews_excluded": record_counts_total["out_of_scope"],
            "unattributed_events": record_counts_total["unattributed"],
            "invalid_evidence_records": invalid_evidence_total,
            "provider_retry_attempts": sum(pair["provider_retry_attempts"] for pair in pairs),
            "provider_retry_unknown_pairs": sum(
                pair["provider_retry_status"] == "unknown" for pair in pairs
            ),
            "failed_provider_attempts": sum(pair["failed_provider_attempts"] for pair in pairs),
            "failed_review_attempts": sum(pair["failed_review_attempts"] for pair in pairs),
            "post_terminal_only_pairs_excluded": post_terminal_only_pairs,
            "post_terminal_only_events_excluded": post_terminal_only_events,
        },
        "exchange_distribution": {
            "n_eventual_clean_with_known_count": len(exchange_values),
            "observed_start_denominator": denominator,
            "median": _percentile(exchange_values, 0.5),
            "p90": _percentile(exchange_values, 0.9),
            "censored_unresolved": len(censored),
            "closed_before_clean": len(closed_before_clean),
            "unknown_exchange_count": sum(
                pair["correction_exchange_count"] is None for pair in pairs
            ),
        },
        "elapsed_from_first_recorded_event_to_clean_seconds": {
            "n": len(elapsed_values),
            "observed_start_denominator": denominator,
            "median": _percentile(elapsed_values, 0.5),
            "p90": _percentile(elapsed_values, 0.9),
            "basis": "first recorded review result or failure to first explicit clean; not assignment-to-clean latency",
            "censored_unresolved": len(censored),
        },
        "cost": {
            "status": "unknown",
            "known_pairs": 0,
            "unknown_pairs": denominator,
            "usd": None,
            "reason": "review-evidence v1 has no per-review price; do not infer cost from model identity or attempts",
        },
        "caps": {
            "status": "unknown",
            "known_pairs": 0,
            "unknown_pairs": denominator,
            "reason": "the evidence API does not expose a verified cap event; do not infer a cap from a round number",
        },
        "unresolved_by_observed_review_round": unresolved_by_round,
        "pairs": pairs,
        "incomplete": True,
    }


def _markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    first = summary["first_pass_clean"]
    eventual = summary["eventual_clean"]
    exchange = report["exchange_distribution"]
    elapsed = report["elapsed_from_first_recorded_event_to_clean_seconds"]
    lines = [
        "# Review exchange report",
        "",
        f"- PRs: {summary['prs']}",
        f"- Observed PR/reviewer starts: {summary['observed_pr_reviewer_starts']}",
        "- Eligible-start coverage: unknown; assignment-only starts are absent from review-evidence v1.",
        f"- First-pass clean: {first['clean']}/{first['observed_start_denominator']} observed starts "
        f"({first['rate_all_observed'] if first['rate_all_observed'] is not None else 'n/a'}); "
        f"{first['unknown_outcomes']} unknown.",
        f"- Eventual clean: {eventual['clean']}/{eventual['observed_start_denominator']} observed starts "
        f"({eventual['rate_all_observed'] if eventual['rate_all_observed'] is not None else 'n/a'}); "
        f"{eventual['unknown_outcomes']} unknown.",
        f"- Exchanges among {exchange['n_eventual_clean_with_known_count']} clean pairs: "
        f"median {exchange['median']}, p90 {exchange['p90']}; "
        f"{exchange['censored_unresolved']} censored and {exchange['closed_before_clean']} closed before clean.",
        f"- Elapsed from first recorded review event to clean: n={elapsed['n']}, "
        f"median {elapsed['median']}s, p90 {elapsed['p90']}s.",
        "- Cost and cap status: unknown; neither is inferred.",
        "",
        "| PR | Reviewer | First pass clean | Exchanges/status | First clean | Final coverage | Outcome | Censored |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for pair in report["pairs"]:
        clean = pair["first_clean"] or pair["first_clean_candidate"]
        first_ref = f"{clean['head'][:12]} @ {clean['submitted']}" if clean else "unknown"
        if pair["first_clean_candidate"]:
            first_ref += " (candidate; history incomplete)"
        first_pass = "unknown" if pair["first_pass_clean"] is None else str(pair["first_pass_clean"]).lower()
        exchanges = pair["correction_exchange_count"]
        exchange_text = (
            f"{exchanges} ({pair['exchange_count_status']})"
            if exchanges is not None
            else "unknown"
        )
        lines.append(
            f"| {pair['repo']}#{pair['number']} | {pair['reviewer']} | {first_pass} | "
            f"{exchange_text} | {first_ref} | {pair['final_coverage']} | "
            f"{pair['outcome']} | {str(pair['censored']).lower()} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="review-evidence.py JSON or JSONL file")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    args = parser.parse_args(argv)
    try:
        records = _load_records(args.input)
        report = analyze(records)
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        print(f"review-exchanges: {exc}", file=sys.stderr)
        return 2
    if args.format == "markdown":
        sys.stdout.write(_markdown(report))
    else:
        json.dump(report, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
