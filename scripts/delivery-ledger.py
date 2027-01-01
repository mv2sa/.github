"""Integrity and scheduling for retained prospective delivery evidence."""

from dataclasses import dataclass, field
from datetime import timedelta


def record_belongs_to(record, repo, number):
    if not isinstance(record, dict):
        return False
    repository, pull = record.get("repository"), record.get("pr")
    slug = repository.get("repo") if isinstance(repository, dict) else None
    pull_number = pull.get("number") if isinstance(pull, dict) else None
    return (isinstance(slug, str) and slug.lower() == repo.lower()
            and type(pull_number) is int and str(pull_number) == str(number))


@dataclass
class RepositoryIntegrity:
    corrupt: dict = field(default_factory=dict)
    bad_captures: dict = field(default_factory=dict)
    pending: dict = field(default_factory=dict)
    bad_deadlines: set = field(default_factory=set)
    unverified_history: set = field(default_factory=set)


def _frozen_start(record):
    facts = record.get("collection_evidence")
    start = facts.get("start") if isinstance(facts, dict) else None
    return start if isinstance(start, dict) and isinstance(start.get("eligibility"), str) else None


def milestone_deadlines(record, window, parse):
    pr, start = record["pr"], _frozen_start(record)
    merged = parse(pr.get("merged_at"))
    if (start is not None and start["eligibility"] in ("eligible", "observed_non_primary")
            and pr.get("merged") is True and merged is not None and merged <= parse(window["lifecycle_until"])):
        return {str(days): merged + timedelta(days=days) for days in window["follow_up_days"]}
    return {}


def _valid_history(entry, record, window, parse):
    if "start_at" not in entry or _frozen_start(record) != {
        "at": entry.get("start_at"), "eligibility": entry.get("eligibility"),
        "protocol_digest": window["protocol_digest"], "window_start": window["start"],
    }:
        return False
    watermark = record.get("source_watermark")
    if watermark is not None and (not isinstance(watermark, list)
                                  or tuple(map(type, watermark)) != (int, str, str, int, int, int, int, str)):
        return False
    observed_at = parse(record.get("last_observed_at"))
    if (observed_at is None or parse(record.get("collected_at")) is None
            or parse(record.get("first_observed_at")) is None
            or parse(entry.get("last_attempt_at")) != observed_at
            or type(entry.get("source_failed")) is not bool
            or entry.get("start_kind") not in ("unknown", "opened_ready", "ready_for_review", "draft_never_ready")
            or entry.get("start_kind") != record["pr"].get("review_start_kind")
            or (entry["start_at"] is not None and parse(entry["start_at"]) is None)
            or not isinstance(entry["eligibility"], str)):
        return False
    observations, outcomes = entry.get("observations"), entry.get("outcomes_at_cutoff")
    return (isinstance(observations, list) and bool(observations)
            and all(isinstance(row, dict) and parse(row.get("observed_at")) is not None
                    and row.get("state") in ("open", "closed", "merged", "unknown")
                    and isinstance(row.get("detail"), str) for row in observations)
            and isinstance(outcomes, dict)
            and all(key in ("end", "lifecycle_until") and isinstance(row, dict)
                    and row.get("state") in ("open", "closed", "merged", "unknown")
                    and isinstance(row.get("detail"), str) and (row.get("at") is None or parse(row["at"]) is not None)
                    for key, row in outcomes.items()))


def repository_integrity(repo, bucket, window, record_digest, validate_capture, parse):
    """Classify damage before the ledger is reused, repaired, or exported."""
    result = RepositoryIntegrity(unverified_history=set(bucket.get("unverified_history", [])))
    for number, entry in bucket["pulls"].items():
        if not isinstance(entry, dict):
            result.corrupt[number] = "record_identity"
            result.bad_captures[number] = None
            continue
        record = entry.get("record")
        anchor = None
        if not record_belongs_to(record, repo, number):
            result.corrupt[number] = "record_identity"
        elif record_digest(record) != record.get("record_digest"):
            result.corrupt[number] = "record_digest"
        else:
            anchor = record if _frozen_start(record) is not None else None
            if not _valid_history(entry, record, window, parse):
                result.corrupt[number] = "observation_history"
        metadata, captures = entry.get("follow_up"), entry.get("captures", {})
        if not isinstance(metadata, dict) or not isinstance(captures, dict):
            # There is no safe way to restore individual milestones from a broken map.
            result.bad_captures[number] = None
            continue
        pending = {key: info for key, info in metadata.items()
                   if key not in captures and isinstance(info, dict)
                   and info.get("captured_at") is None and info.get("record_digest") is None}
        immutable = (metadata.keys() | captures.keys()) - pending.keys()
        invalid = {key for key in immutable if not validate_capture(entry, key)
                   or not record_belongs_to(captures.get(key), repo, number)}
        if invalid:
            result.bad_captures[number] = invalid
        verified = [captures[key] for key in sorted(captures.keys() - invalid) if _frozen_start(captures[key]) is not None]
        if anchor is None and verified and len({capture["pr"]["merged_at"] for capture in verified}) == 1:
            anchor = verified[0]
        if anchor is None:
            # Confirm an unresolved obligation with a fresh read rather than trusting its date.
            if pending:
                result.pending[number] = (None,)
            continue
        deadlines = {key: due for key, due in milestone_deadlines(anchor, window, parse).items()
                     if key not in immutable}
        result.pending[number] = tuple(deadlines.values())
        if pending.keys() != deadlines.keys() or any(parse(pending[key].get("due_at")) != due for key, due in deadlines.items()):
            result.bad_deadlines.add(number)
    result.unverified_history.update(result.corrupt.keys() | result.bad_captures.keys() | result.bad_deadlines)
    return result
