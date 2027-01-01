"""Integrity and scheduling for retained prospective delivery evidence."""

from dataclasses import dataclass, field
from datetime import timedelta


def readable_repository(bucket, window, now, parse):
    """Check containers and keys before scans mutate a repository or exports inspect it."""
    def pull_key(value):
        return (isinstance(value, str) and 1 <= len(value) <= 10
                and value.isascii() and value.isdecimal() and not value.startswith("0"))

    if not isinstance(bucket, dict):
        return False
    start = parse(window["start"])

    def valid_timestamp(key):
        if bucket.get(key) is None:
            return True
        at = parse(bucket[key])
        return at is not None and at <= now and (key != "scanned_through" or at >= start)

    pulls, policy = bucket.get("pulls"), bucket.get("policy")
    disputes = bucket.get("conflict_evidence", {})
    return ("scanned_through" in bucket and isinstance(pulls, dict) and all(map(pull_key, pulls))
            and isinstance(policy, list)
            and all(isinstance(row, dict) and isinstance(row.get("ref"), dict)
                    and isinstance(row["ref"].get("digest"), str) for row in policy)
            and all(isinstance(bucket.get(key, []), list) and all(map(pull_key, bucket.get(key, [])))
                    for key in ("pending_pulls", "unverified_history", "pending_conflicts"))
            and isinstance(disputes, dict)
            and all(pull_key(key) and isinstance(evidence, dict)
                    and evidence.get("kind") in ("start", "merge")
                    and parse(evidence.get("observed_at")) is not None
                    and (evidence.get("reported_at") is None or parse(evidence["reported_at"]) is not None)
                    and (evidence.get("event_id") is None
                         or type(evidence["event_id"]) is int and evidence["event_id"] > 0)
                    for key, evidence in disputes.items())
            and all(map(valid_timestamp, ("scanned_through", "last_success_at", "last_attempt_at")))
            and all(type(bucket.get(key, False)) is bool
                    for key in ("failed", "backfill_pending", "enrollment_history_missing")))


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
    recovery: dict = field(default_factory=dict)
    conflicting: set = field(default_factory=set)
    capture_starts: dict = field(default_factory=dict)
    pending_conflicts: set = field(default_factory=set)

    @property
    def unresolved_history(self):
        return self.unverified_history | self.pending_conflicts


def frozen_start(record):
    facts = record.get("collection_evidence")
    start = facts.get("start") if isinstance(facts, dict) else None
    return start if isinstance(start, dict) and isinstance(start.get("eligibility"), str) else None


def _belongs_to_window(record, window):
    start = frozen_start(record)
    return (start is not None and start.get("protocol_digest") == window["protocol_digest"]
            and start.get("window_start") == window["start"])


def observation_time(record, parse):
    observed, first = parse(record.get("last_observed_at")), parse(record.get("first_observed_at"))
    if observed is not None and first is not None and first <= observed and parse(record.get("collected_at")) == observed:
        return observed
    return None


def milestone_deadlines(record, window, parse):
    pr, start = record["pr"], frozen_start(record)
    merged = parse(pr.get("merged_at"))
    if (start is not None and start["eligibility"] in ("eligible", "observed_non_primary")
            and pr.get("merged") is True and merged is not None and merged <= parse(window["lifecycle_until"])):
        return {str(days): merged + timedelta(days=days) for days in window["follow_up_days"]}
    return {}


def _valid_history(entry, record, window, parse):
    if "start_at" not in entry or frozen_start(record) != {
        "at": entry.get("start_at"), "eligibility": entry.get("eligibility"),
        "protocol_digest": window["protocol_digest"], "window_start": window["start"],
    }:
        return False
    watermark = record.get("source_watermark")
    if watermark is not None and (not isinstance(watermark, list)
                                  or tuple(map(type, watermark)) != (int, str, str, int, int, int, int, str)):
        return False
    observed_at = observation_time(record, parse)
    if (observed_at is None or parse(entry.get("last_attempt_at")) != observed_at
            or type(entry.get("source_failed")) is not bool
            or entry.get("start_kind") not in ("unknown", "opened_ready", "ready_for_review", "draft_never_ready")
            or entry.get("start_kind") != record["pr"].get("review_start_kind")
            or (entry["start_at"] is not None and parse(entry["start_at"]) is None)
            or not isinstance(entry["eligibility"], str)):
        return False
    observations, outcomes = entry.get("observations"), entry.get("outcomes_at_cutoff")
    if not isinstance(observations, list) or not observations:
        return False
    prior_time = parse(record["first_observed_at"])
    for row in observations:
        at = parse(row.get("observed_at")) if isinstance(row, dict) else None
        if (at is None or not prior_time <= at <= observed_at
                or row.get("state") not in ("open", "closed", "merged", "unknown")
                or not isinstance(row.get("detail"), str)):
            return False
        prior_time = at
    latest, pr = observations[-1], record["pr"]
    return (all(key in latest and latest[key] == pr.get(key) for key in ("state", "head_sha", "base_sha", "draft"))
            and type(latest["draft"]) is type(pr.get("draft"))
            and ("base_ref" not in latest or latest["base_ref"] == pr.get("base_ref"))
            and isinstance(outcomes, dict)
            and all(key in ("end", "lifecycle_until") and isinstance(row, dict)
                    and row.get("state") in ("open", "closed", "merged", "unknown")
                    and isinstance(row.get("detail"), str) and (row.get("at") is None or parse(row["at"]) is not None)
                    for key, row in outcomes.items()))


def repository_integrity(repo, bucket, window, record_digest, validate_capture, parse):
    """Classify damage before the ledger is reused, repaired, or exported."""
    result = RepositoryIntegrity(unverified_history=set(bucket.get("unverified_history", [])),
                                 pending_conflicts=set(bucket.get("pending_conflicts", []))
                                 | bucket.get("conflict_evidence", {}).keys())
    for number, entry in bucket["pulls"].items():
        if not isinstance(entry, dict):
            result.corrupt[number] = "record_identity"
            result.bad_captures[number] = None
            continue
        record = entry.get("record")
        current = None
        if not record_belongs_to(record, repo, number):
            result.corrupt[number] = "record_identity"
        elif record_digest(record) != record.get("record_digest"):
            result.corrupt[number] = "record_digest"
        elif not _belongs_to_window(record, window):
            result.corrupt[number] = "record_observation"
        else:
            current = record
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
                   or not record_belongs_to(captures.get(key), repo, number)
                   or not _belongs_to_window(captures[key], window)}
        if invalid:
            result.bad_captures[number] = invalid
        verified_captures = [captures[key] for key in sorted(captures.keys() - invalid)]
        verified = ([current] if current is not None else []) + verified_captures
        if not verified:
            # Confirm an unresolved obligation with a fresh read rather than trusting its date.
            if pending:
                result.pending[number] = (None,)
            continue
        merged = [evidence for evidence in verified if parse(evidence["pr"].get("merged_at")) is not None]
        anchor = merged[0] if merged else verified[0]
        if (any(frozen_start(evidence) != frozen_start(anchor) for evidence in verified)
                or len({parse(evidence["pr"]["merged_at"]) for evidence in merged}) > 1):
            result.corrupt[number] = "conflicting_history"
            result.conflicting.add(number)
            continue
        if verified_captures:
            result.capture_starts[number] = frozen_start(verified_captures[0])
        if current is not None and anchor is not current and number not in result.corrupt:
            # A pre-merge snapshot cannot supersede an established merge.
            result.corrupt[number] = "record_observation"
        if number in result.corrupt:
            result.recovery[number] = (anchor, [evidence for evidence in verified if evidence is not anchor])
        deadlines = {key: due for key, due in milestone_deadlines(anchor, window, parse).items()
                     if key not in immutable}
        result.pending[number] = tuple(deadlines.values())
        if pending.keys() != deadlines.keys() or any(parse(pending[key].get("due_at")) != due for key, due in deadlines.items()):
            result.bad_deadlines.add(number)
    result.unverified_history.update(result.corrupt.keys() | result.bad_captures.keys() | result.bad_deadlines)
    return result
