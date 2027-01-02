#!/usr/bin/env python3
"""Restartable prospective collection into the private local delivery ledger."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import stat
import sys
import tempfile
from collections import Counter
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path

from importlib.util import module_from_spec, spec_from_file_location


def sibling(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


BASE = sibling("delivery-baseline")
OBS = sibling("observation-protocol")
INV = sibling("inventory-rules")
LEDGER = sibling("delivery-ledger")
HEALTH = sibling("delivery-health")
REVIEW_EVIDENCE = sibling("observation-review-evidence")
parse_ts, fmt_ts = BASE.parse_ts, BASE.fmt_ts
ROOT = Path(__file__).resolve().parents[1]
OVERLAP = timedelta(days=2)
LIFECYCLE_GRACE = timedelta(days=90)
RETENTION_GRACE = timedelta(days=7)
PAGE_SIZE = 100
MILESTONE_DAYS = {str(days): days for days in OBS.REQUIRED_FOLLOW_UP_WINDOWS}
FROZEN_ELIGIBILITY = {
    "eligible", "observed_non_primary", "non_default_base", "bot_authored",
    "trivial_zero_diff", "pilot_or_synthetic",
}
ADMIN_INVENTORY_FIELDS = {
    "branch_rules.classic_protection", "reviewers.repo_variables", "workflows.activation_states",
    "workflows.actions_permissions", "workflows.actions_workflow_permissions",
    "central_review.variables", "central_review.has_private_key_secret",
}
INVENTORY_PERMISSION_GAPS = {
    "central_review.app_installations", "reviewers.vendor_app_installations", "reviewers.central_review.app_installed",
}


class CollectionError(RuntimeError):
    """A machine-readable failure code safe to surface outside the private ledger."""


class ObservationConflict(CollectionError):
    """A fresh source read contradicts an established obligation."""

    def __init__(self, kind, reported_at, event_id=None):
        super().__init__(f"conflicting_{kind}")
        self.evidence = {"kind": kind, "reported_at": fmt_ts(parse_ts(reported_at)), "event_id": event_id}


def _window(protocol, day_zero):
    manifest = OBS.build_baseline(protocol, day_zero_utc=day_zero)
    own = manifest["window"]
    end = parse_ts(own["end_utc"])
    follow_up = own["follow_up_windows_days"]
    lifecycle_until = end + LIFECYCLE_GRACE
    return {
        "protocol_digest": manifest["protocol_digest"],
        "start": own["start_utc"],
        "end": own["end_utc"],
        "follow_up_days": follow_up,
        "lifecycle_until": fmt_ts(lifecycle_until),
        "expires_at": fmt_ts(lifecycle_until + timedelta(days=max(follow_up)) + RETENTION_GRACE),
    }


def new_state(window, repos):
    return {
        "schema_version": 1,
        "window": window,
        "repositories": {repo: {"scanned_through": None, "policy": [], "pulls": {}} for repo in repos},
    }


def stored_expiry(state):
    if not isinstance(state, dict) or state.get("schema_version") != 1:
        raise CollectionError("state_window_or_version_mismatch")
    window = state["window"]
    start, end, cutoff, expiry = (parse_ts(window[key]) for key in ("start", "end", "lifecycle_until", "expires_at"))
    if (not all((start, end, cutoff, expiry)) or not start < end
            or cutoff != end + LIFECYCLE_GRACE
            or window["follow_up_days"] != list(OBS.REQUIRED_FOLLOW_UP_WINDOWS)
            or expiry != cutoff + timedelta(days=max(OBS.REQUIRED_FOLLOW_UP_WINDOWS)) + RETENTION_GRACE):
        raise CollectionError("invalid_state_retention")
    return expiry


@contextmanager
def locked_directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise CollectionError("state_directory_not_private")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise CollectionError("collector_already_running") from exc
        for name in os.listdir(fd):
            if name.startswith(".state-"):
                os.unlink(name, dir_fd=fd)
        yield fd
    finally:
        os.close(fd)


def read_private_json(directory_fd, filename, *, max_bytes=None):
    try:
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    except FileNotFoundError:
        return None
    with os.fdopen(fd) as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise CollectionError("input_file_not_private")
        if max_bytes is not None:
            if info.st_size > max_bytes:
                raise CollectionError("input_file_too_large")
            text = file.read(max_bytes + 1)
            if len(text) > max_bytes:
                raise CollectionError("input_file_too_large")
            return json.loads(text)
        return json.load(file)


def read_state(directory_fd):
    return read_private_json(directory_fd, "state.json")


def save_state(path, directory_fd, state):
    # Same-filesystem replacement keeps the checkpoint and observations in one transaction.
    with tempfile.NamedTemporaryFile(mode="w", dir=path, prefix=".state-", delete=False) as file:
        temporary = Path(file.name).name
        try:
            json.dump(state, file, sort_keys=True, separators=(",", ":"))
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
            os.replace(temporary, "state.json", src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
            os.fsync(directory_fd)
        finally:
            try:
                os.unlink(temporary, dir_fd=directory_fd)
            except FileNotFoundError:
                pass


def pull_page(repo, page):
    path = f"repos/{BASE.validate_repo_slug(repo)}/pulls?state=all&sort=updated&direction=desc"
    rows, error = BASE._gh_api_json(f"{path}&per_page={PAGE_SIZE}&page={page}")
    if error or not isinstance(rows, list):
        raise CollectionError("pull_listing_unavailable")
    return rows


def updated_pulls(repo, since, get_page=pull_page):
    """Read beyond the first page until the update floor; overlap protects moving page boundaries."""
    result = {}
    page = 1
    while True:
        rows = get_page(repo, page)
        for row in rows:
            updated = parse_ts(row.get("updated_at"))
            number = row.get("number")
            if updated is None or type(number) is not int or number < 1:
                raise CollectionError("invalid_pull_listing")
            if updated >= since:
                result.setdefault(str(number), row)
        if len(rows) < PAGE_SIZE or (rows and parse_ts(rows[-1]["updated_at"]) < since):
            return result
        page += 1


def review_start(record):
    pr, facts = record["pr"], record["collection_evidence"]
    transitions = [event for event in facts["lifecycle"]
                   if event["kind"] in {"ready_for_review", "convert_to_draft"}]
    created = parse_ts(pr["created_at"])
    if not facts["timeline_available"] or created is None or any(
        parse_ts(event["at"]) is None or parse_ts(event["at"]) < created for event in transitions
    ):
        return None, "unknown"
    if transitions:
        first = min(transitions, key=lambda event: (parse_ts(event["at"]), event["id"] or 0))
        if first["kind"] == "ready_for_review":
            return first["at"], "ready_for_review"
        return pr["created_at"], "opened_ready"
    if pr["draft"] is True:
        return None, "draft_never_ready"
    return (pr["created_at"], "opened_ready") if pr["draft"] is False else (None, "unknown")


def sanitize(value):
    if isinstance(value, dict):
        return {key: sanitize(item) for key, item in value.items() if not BASE.has_privacy_leak(key)}
    if isinstance(value, list):
        return [sanitize(item) for item in value]
    if isinstance(value, str) and BASE.has_privacy_leak(value):
        return "unknown"
    return value


def private_record(record, repos, labels):
    """Baseline's compact references, with open-ended labels, diagnostics and outside links removed."""
    record = sanitize(record)
    pr = record["pr"]
    repo = record["repository"]["repo"]
    pr["url"] = f"https://github.com/{repo}/pull/{pr['number']}"
    pr["labels"] = sorted(set(pr["labels"]) & labels)
    policy = record["policy"]
    policy["observed_reviewer_labels"] = sorted(set(policy["observed_reviewer_labels"]) & labels)
    for gap in record["missing_data"]:
        gap.pop("detail", None)
    for field in ("linked_issues", "cross_references"):
        record["follow_up"][field] = [
            link for link in record["follow_up"][field] if link["repo"].lower() in repos
        ]
    return record


def source_failed(record):
    """Retry source failures; expected attribution/coverage gaps are reported by 2.8."""
    for gap in record["missing_data"]:
        if (
            gap.get("section") == "review_evidence"
            and gap.get("field") == "comment_edit_statuses"
            and gap.get("reason") == "unavailable"
        ):
            return True
        if gap["reason"] == "not_found" and str(gap["field"]).startswith("check_runs:"):
            # GitHub can no longer resolve an old force-pushed revision; retain the explicit gap.
            continue
        if gap["reason"] in {"api_error", "gh_exec_error", "api_timeout", "invalid_json", "forbidden", "not_found",
                             "central_config_unavailable"}:
            return True
    return not record["collection_evidence"]["timeline_available"]


def preserve_history(previous, record, *, recovering=False):
    """Latest fetched state may reopen a PR; union historical references, not old verdicts."""
    history = deepcopy(previous)
    if recovering:
        history.pop("source_watermark", None)
        if LEDGER.observation_time(history, parse_ts) is None:
            for key in ("collected_at", "first_observed_at", "last_observed_at"):
                history.pop(key, None)
    latest = BASE._merge_historical_refs(history, record)
    latest["source_watermark"] = list(BASE._raw_source_watermark(record))
    old = previous["collection_evidence"]
    new = latest["collection_evidence"]
    REVIEW_EVIDENCE.retain_history(old.get("review_exchange"), new.get("review_exchange"),
                                   previous_at=LEDGER.observation_time(previous, parse_ts), recovering=recovering)
    # No title, text, or arbitrary GitHub payload becomes a historical key.
    for field in ("lifecycle", "checkpoints", "benchmark_attempts"):
        prior_rows = old.get(field, [])
        prior_contract_version = old.get("trust_contract_version")
        if field in {"checkpoints", "benchmark_attempts"} and (
            type(prior_contract_version) is not int
            or prior_contract_version != BASE.COLLECTION_EVIDENCE_TRUST_VERSION
        ):
            # Older ledgers lack publisher/edit-status guarantees and cannot be revalidated
            # from the sanitized reference-only rows, so do not restore their comment evidence.
            prior_rows = []
        unique = {json.dumps(item, sort_keys=True): item for item in prior_rows + new.get(field, [])}
        new[field] = sorted(unique.values(), key=lambda item: (item["at"] or "", item["id"] or 0))
    current_refs = {(row["source"], row["id"], row["head"]) for row in record["review_evidence"]["entries"]}
    for revision in latest["revisions"]:
        for ref in revision["review_refs"]:
            if not revision["is_final"] or (ref["source"], ref["id"], revision["head_sha"]) not in current_refs:
                ref["current"] = False
    return latest


def valid_capture(entry, milestone):
    """Verify capture contents and dates; repository_integrity binds them to their ledger owner."""
    metadata = entry.get("follow_up", {}).get(milestone, {})
    snapshot = entry.get("captures", {}).get(milestone)
    days = MILESTONE_DAYS.get(milestone)
    if days is None or not isinstance(metadata, dict) or not isinstance(snapshot, dict):
        return False
    pr = snapshot.get("pr")
    merged_at = parse_ts(pr.get("merged_at")) if isinstance(pr, dict) else None
    at = parse_ts(metadata.get("captured_at"))
    due = parse_ts(metadata.get("due_at"))
    return bool(merged_at and at and due and due - merged_at == timedelta(days=days)
                and at >= due and LEDGER.observation_time(snapshot, parse_ts) == at
                and BASE.record_digest(snapshot) == snapshot.get("record_digest") == metadata.get("record_digest"))


def freeze_review_exchange(previous, facts, end):
    """Keep the last in-window evidence view once collection moves past the cutoff."""
    at = LEDGER.observation_time(previous, parse_ts)
    old = previous["collection_evidence"]
    if at is None:
        return
    if at > end:
        saved = old.get("review_exchange_at_cutoff")
        if isinstance(saved, dict) and saved.get("cutoff") == fmt_ts(end):
            facts["review_exchange_at_cutoff"] = deepcopy(saved)
        return
    projection = old.get("review_exchange")
    if REVIEW_EVIDENCE.rows_from(projection) is None:
        return
    pr, merge = previous["pr"], previous.get("merge") or {}
    open_censored = pr.get("state") == "open" and previous["timing"]["window"].get("censored") is True
    facts["review_exchange_at_cutoff"] = {
        "cutoff": fmt_ts(end), "collected_at": previous["collected_at"], "projection": deepcopy(projection),
        "head_sha": pr.get("head_sha"), "base_ref": pr.get("base_ref"), "base_sha": pr.get("base_sha"),
        "merge_base_sha": merge.get("merge_base_sha"), "merge_base_verified": merge.get("merge_base_verified"),
        "retargets": [event["at"] for event in old["lifecycle"] if event["kind"] == "base_ref_changed"],
        "source_record_complete": (not previous.get("missing_data") and (open_censored or not previous.get("incomplete"))
                                   and type(pr.get("draft")) is bool
                                   and previous.get("observation", {}).get("complete", True) is True),
    }


def save_observation(prior, record, window, protocol, excluded, now, *, policy_available,
                     recovery_history=None, capture_start=None):
    if prior is not None:
        record = preserve_history(prior["record"], record, recovering=recovery_history is not None)
    for evidence in recovery_history or ():
        record = preserve_history(evidence, record, recovering=True)
    ready_at, kind = review_start(record)
    if prior and kind == "unknown" and prior["start_at"] is not None:
        ready_at = prior["record"]["pr"].get("ready_for_review_at")
        kind = prior["start_kind"]
    pr, facts = record["pr"], record["collection_evidence"]
    if ready_at and kind == "ready_for_review":
        pr["ready_for_review_at"] = ready_at
    pr["review_start_kind"] = kind
    norm = OBS._normalize_record(record, protocol, 0)
    first = norm["eligible_start_at"]
    if ((recovery_history is not None and prior["eligibility"] in FROZEN_ELIGIBILITY and prior["start_at"] != first)
            or (capture_start is not None and capture_start["at"] != first)):
        event_id = next((event["id"] for event in facts["lifecycle"]
                         if event["kind"] == "ready_for_review" and event["at"] == first
                         and type(event.get("id")) is int and event["id"] > 0), None)
        raise ObservationConflict("start", first, event_id)
    start, end = parse_ts(window["start"]), parse_ts(window["end"])
    when = parse_ts(first)
    if prior is None:
        created = parse_ts(pr["created_at"])
        if when and not start <= when < end:
            return None
        if not when and created and (created >= end or (created < start and kind == "draft_never_ready")):
            return None

    eligibility = protocol["eligible_starts"]
    base_uncertain = eligibility["require_default_base_branch"] and (norm["base_branch_unknown"] or any(
        when and event["kind"] == "base_ref_changed" and event["at"] and parse_ts(event["at"]) >= when
        for event in facts["lifecycle"]
    ))
    if base_uncertain:
        norm["is_default_base"] = None
    status = OBS.start_exclusion(norm, eligibility, excluded, cutoff=end)
    if when and when < start:
        status = "historical_feasibility"
    elif when and when >= end:
        status = "post_window"
    elif (when and prior and prior["start_at"] == first and prior["eligibility"] in FROZEN_ELIGIBILITY
          and (recovery_history is not None or status not in {"draft_never_ready", "post_window"})):
        status = prior["eligibility"]
    elif status is None:
        repo_config = protocol["enrolled_repositories"]["repositories"][norm["repo"]]
        if kind == "unknown":
            status = "unknown_start"
        elif base_uncertain:
            status = "unknown_base"
        else:
            status = "eligible" if repo_config["primary_exchange_cohort"] else "observed_non_primary"
    facts["start"] = {
        "eligibility": status, "at": first, "protocol_digest": window["protocol_digest"],
        "window_start": window["start"],
    }
    if capture_start is not None and facts["start"] != capture_start:
        raise ObservationConflict("start", first)
    checkpoints = facts["checkpoints"]
    approval_times = [
        submitted
        for entry in record["review_evidence"]["entries"]
        if entry.get("technical_approval_eligible") is True
        and (submitted := parse_ts(entry.get("submitted"))) is not None
    ]
    latest_approval = max(approval_times, default=None)
    capped = any(
        item["head"] == pr["head_sha"] and item["base_ref"] == pr["base_ref"]
        and item["base_sha"] is not None and item["base_sha"] == pr["base_sha"]
        and (checkpoint_at := parse_ts(item.get("at"))) is not None
        and (latest_approval is None or checkpoint_at >= latest_approval)
        for item in checkpoints
    )
    abandoned = facts["abandoned"] or any(
        event["abandoned"] and event["at"] == pr["closed_at"] for event in facts["lifecycle"]
    )
    outcome = {
        "state": pr["state"],
        "detail": ("abandoned" if abandoned else "closed_unmerged") if pr["state"] == "closed"
        else ("capped" if capped else "open") if pr["state"] == "open" else pr["state"],
        "head_sha": pr["head_sha"],
        "base_sha": pr["base_sha"],
        "base_ref": pr["base_ref"],
        "draft": pr["draft"],
    }
    record["observation"] = {"convergence_cap_reached": bool(checkpoints)}
    record["first_observed_at"] = record.get("first_observed_at") or fmt_ts(now)
    record["last_observed_at"] = fmt_ts(now)
    if now > end and prior is not None and recovery_history is None:
        freeze_review_exchange(prior["record"], facts, end)
    record["record_digest"] = BASE.record_digest(record)
    observations = list(prior["observations"]) if prior else []
    if not observations or any(observations[-1].get(key) != value for key, value in outcome.items()):
        observations.append(dict(outcome, observed_at=fmt_ts(now)))

    follow_up, captures = {}, {}
    capture_ready = policy_available and not source_failed(record)
    for key, due in LEDGER.milestone_deadlines(record, window, parse_ts).items():
        follow_up[key] = {"due_at": fmt_ts(due), "captured_at": None, "record_digest": None}
        if prior and valid_capture(prior, key):
            follow_up[key] = prior["follow_up"][key]
            captures[key] = prior["captures"][key]
        elif now >= due and capture_ready:
            follow_up[key].update(captured_at=fmt_ts(now), record_digest=record["record_digest"])
            captures[key] = deepcopy(record)
    as_of = {key: OBS.collection_outcome_at(pr, facts, record["collected_at"], parse_ts(window[key]),
                                           inclusive=key == "lifecycle_until")
             for key in ("end", "lifecycle_until") if now >= parse_ts(window[key])}
    return {
        "start_at": first,
        "start_kind": kind,
        "eligibility": status,
        "observations": observations,
        "outcomes_at_cutoff": as_of,
        "follow_up": follow_up,
        "captures": captures,
        "last_attempt_at": fmt_ts(now),
        "source_failed": source_failed(record),
        "record": record,
    }


def due_for_refresh(entry, window, now, *, lifecycle_pending, corrupt=False, pending_deadlines=()):
    if entry.get("source_failed") is True:
        return True
    if lifecycle_pending:
        if corrupt or entry["record"]["pr"]["state"] == "open":
            return True
        if any(key not in entry.get("outcomes_at_cutoff", {}) and now >= parse_ts(window[key])
               for key in ("end", "lifecycle_until")):
            return True
    return any(due is None or due <= now for due in pending_deadlines)


def recovery_prior(anchor):
    start = LEDGER.frozen_start(anchor)
    return {
        "record": anchor, "start_at": start["at"], "eligibility": start["eligibility"],
        "start_kind": anchor["pr"].get("review_start_kind", "unknown"),
        "observations": [],
    }


def inventory_source_failed(unknowns):
    for item in unknowns:
        reason, field = item["reason"], item["field"]
        # Inventory already consumes confirmed absence (for example, no workflow directory).
        # A 404 still present in its unknowns is a failed read, not a known empty source.
        if reason in {"api_error", "parse_error", "not_found", "file_too_large"}:
            return True
        if (reason in {"forbidden", "unauthorized", "requires_github_app_auth"}
                and field not in ADMIN_INVENTORY_FIELDS | INVENTORY_PERMISSION_GAPS
                and not field.startswith("workflows.activation.")):
            return True
    return False


def collect(state, protocol, inventory, labels, now, fetch, enumerate_pulls, persist, *, backfill=False, repair=None):
    window = state["window"]
    start = parse_ts(window["start"])
    enrolled = protocol["enrolled_repositories"]["repositories"]
    excluded = set(protocol["exclusions"]["excluded_labels"])
    retained_repos = {slug.lower() for slug in enrolled}
    retained_labels = labels | excluded
    counts = Counter()
    available_policy = {row["repo"].lower(): row for row in inventory["repositories"]}
    shared_policy_failed = inventory_source_failed(inventory.get("central_review", {}).get("unknowns", []))
    for repo, bucket in state["repositories"].items():
        if repair is not None and repo not in repair:
            continue
        if not LEDGER.readable_repository(bucket, window, now, parse_ts):
            counts["repositories_with_unreadable_history"] += 1
            continue
        policy = available_policy.get(repo.lower())
        if policy is not None:
            # Reuse the baseline's bounded policy projection, including the original inventory digest.
            joined = BASE.join_policy_reference(repo, {"base": {"ref": policy["default_branch"]}}, {}, inventory, [])
            joined.pop("_required_check_specs", None)
            history = bucket["policy"]
            if not history or history[-1]["ref"]["digest"] != joined["ref"]["digest"]:
                history.append(sanitize(joined))
            policy_available = not (shared_policy_failed or inventory_source_failed(joined["inventory_unknowns"]))
            if not policy_available:
                counts["repositories_with_partial_inventory"] += 1
        else:
            policy_available = False
            counts["repositories_without_inventory"] += 1
        collection_failed = (not policy_available or bucket.get("enrollment_history_missing", False)
                             or (repair is not None and bucket.get("failed", False)))
        if bucket.get("enrollment_history_missing"):
            counts["repositories_with_unverified_enrollment_history"] += 1

        checkpoint = parse_ts(bucket["scanned_through"])
        pulls = bucket["pulls"]
        integrity = LEDGER.repository_integrity(repo, bucket, window, BASE.record_digest, valid_capture, parse_ts)
        corrupt_pulls, bad_captures = integrity.corrupt, integrity.bad_captures
        unverified_history = integrity.unverified_history
        if unverified_history:
            bucket["unverified_history"] = sorted(unverified_history, key=int)
            counts["repositories_with_unverified_history"] += 1
        conflicts = integrity.pending_conflicts
        conflict_evidence = dict(bucket.get("conflict_evidence", {}))
        pending = set(bucket.get("pending_pulls", [])) - conflicts
        # Keep looking for missed in-window starts until the lifecycle grace period ends.
        cutoff = parse_ts(window["lifecycle_until"])
        replay = backfill or bucket.get("backfill_pending", False)
        should_scan = repair is None and now >= start and (now <= cutoff or checkpoint is None or checkpoint < cutoff or replay)
        numbers = set(repair[repo]) if repair is not None else pending | {
            number for number, item in pulls.items()
            if bad_captures.get(number, ()) is not None and number not in integrity.conflicting
            and number not in conflicts
            and due_for_refresh(item, window, now, lifecycle_pending=should_scan,
                                corrupt=number in corrupt_pulls, pending_deadlines=integrity.pending.get(number, ()))
        }
        if should_scan:
            floor = start if replay or checkpoint is None or checkpoint - start <= OVERLAP else checkpoint - OVERLAP
            try:
                listed = enumerate_pulls(repo, floor)
                numbers.update(number for number, row in listed.items()
                               if number in pulls or parse_ts(row.get("created_at")) is None
                               or parse_ts(row["created_at"]) < parse_ts(window["end"]))
            except CollectionError:
                collection_failed = True
                counts["failed_listings"] += 1

        for number in sorted(numbers, key=int):
            if bad_captures.get(number, ()) is None or number in integrity.conflicting or number in conflicts:
                continue
            prior = pulls.get(number)
            original = prior
            corrupt = number in corrupt_pulls
            recovery_history = None
            if corrupt:
                prior = None
                if number in integrity.recovery:
                    anchor, recovery_history = integrity.recovery[number]
                    prior = recovery_prior(anchor)
            try:
                snapshot = fetch(repo, int(number))
            except (RuntimeError, OSError):
                collection_failed = True
                pending.add(number)
                counts["failed_pulls"] += 1
                continue
            if not LEDGER.record_belongs_to(snapshot, repo, number):
                collection_failed = True
                pending.add(number)
                counts["mismatched_pulls"] += 1
                continue
            record = private_record(snapshot, retained_repos, retained_labels)
            established_merge = parse_ts(prior["record"]["pr"].get("merged_at")) if prior else None
            reported_merge = parse_ts(record["pr"].get("merged_at"))
            stale = prior is not None and (record["pr"]["updated_at"] or "") < (prior["record"]["pr"]["updated_at"] or "")
            partial = source_failed(record)
            observed = parse_ts(record["collected_at"]) or now
            try:
                # Auxiliary endpoint failures do not change what a fresh PR response says about its merge.
                # Only a stale response can legitimately predate an established merge.
                if (established_merge is not None and reported_merge != established_merge
                        and (reported_merge is not None or not stale)):
                    raise ObservationConflict("merge", record["pr"].get("merged_at"))
                if stale:
                    collection_failed = True
                    pending.add(number)
                    counts["stale_pulls"] += 1
                    continue
                if partial:
                    collection_failed = True
                    pending.add(number)
                    counts["partial_pulls"] += 1
                    if corrupt or (prior and not prior["source_failed"]):
                        # Keep the last successful snapshot and its confirmed cutoffs while retrying.
                        continue
                observation = save_observation(prior, record, window, protocol, excluded, observed,
                                               policy_available=policy_available, recovery_history=recovery_history,
                                               capture_start=integrity.capture_starts.get(number))
            except ObservationConflict as exc:
                collection_failed = True
                conflicts.add(number)
                pending.discard(number)
                conflict_evidence[number] = dict(exc.evidence, observed_at=fmt_ts(observed))
                counts["conflicting_pulls"] += 1
                continue
            if not partial:
                pending.discard(number)
            if observation is not None:
                # A later read cannot recreate a milestone. Captures belong to the ledger,
                # independently of current record integrity or eligibility.
                retained = set(bad_captures.get(number, ()))
                if original is not None:
                    retained.update(original.get("captures", {}))
                for key in retained:
                    observation["follow_up"].pop(key, None)
                    observation["captures"].pop(key, None)
                    if key in original["follow_up"]:
                        observation["follow_up"][key] = original["follow_up"][key]
                    if key in original.get("captures", {}):
                        observation["captures"][key] = original["captures"][key]
                pulls[number] = observation
                counts["retained_pulls"] += 1
        # Quarantine blocks health and export without replaying a successful scan.
        if should_scan and not collection_failed:
            bucket["scanned_through"] = fmt_ts(now)
        bucket["failed"] = collection_failed or bool(unverified_history or conflicts)
        if not bucket["failed"]:
            bucket["last_success_at"] = fmt_ts(now)
        bucket["last_attempt_at"] = fmt_ts(now)
        bucket["pending_pulls"] = sorted(pending, key=int)
        if conflicts:
            bucket["pending_conflicts"] = sorted(conflicts, key=int)
            counts["repositories_with_pending_conflicts"] += 1
        if conflict_evidence:
            bucket["conflict_evidence"] = conflict_evidence
        if repair is None:
            bucket["backfill_pending"] = bool(replay and should_scan and collection_failed)
        persist(state)
    return counts


def collect_with_health(state, protocol, inventory, labels, now, fetch, enumerate_pulls, persist,
                        *, backfill=False, enumerate_repo=HEALTH.enumerate_repository):
    history = state.get("health", {})
    usable, verified = HEALTH.verified_history(history, parse_ts)
    checkpoint = HEALTH.due_checkpoint(state["window"], usable, now, parse_ts, fmt_ts)
    name = checkpoint["checkpoint"] if checkpoint else None
    if not isinstance(history, dict) or (name in history and name not in usable):
        # Never overwrite a damaged checkpoint with a later reading.
        checkpoint = None
    pre_run_stale = HEALTH.heartbeat_gaps(state, now, parse_ts) if checkpoint else []
    counts = collect(state, protocol, inventory, labels, now, fetch, enumerate_pulls, persist, backfill=backfill)
    if not verified:
        counts["checkpoint_history_not_verified"] = True
    if checkpoint is None:
        return counts, None

    independent = HEALTH.collect_independent(state, protocol, now, OBS, parse_ts, enumerate_repo)
    report, repairs = HEALTH.reconcile(state, protocol, independent, now, OBS, BASE, LEDGER, valid_capture, parse_ts, fmt_ts)
    if repairs:
        counts.update(collect(state, protocol, inventory, labels, now, fetch, enumerate_pulls, persist, repair=repairs))
        report, _ = HEALTH.reconcile(state, protocol, independent, now, OBS, BASE, LEDGER, valid_capture, parse_ts, fmt_ts)

    preserved = usable.get(name, {})
    report.update(checkpoint)
    report["first_evaluated_at"] = preserved.get("first_evaluated_at", fmt_ts(now))
    report["was_late"] = parse_ts(report["first_evaluated_at"]) - parse_ts(report["due_at"]) > HEALTH.HEARTBEAT_LIMIT
    report["stale_before_recovery"] = sorted(set(pre_run_stale) | set(preserved.get("stale_before_recovery", [])))
    report["missing_collectors_before_recovery"] = sorted(set(state.pop("missing_collectors", []))
                                                          | set(preserved.get("missing_collectors_before_recovery", [])))
    attempted = {repo: set(numbers) for repo, numbers in preserved.get("repair_attempted", {}).items()}
    for repo, numbers in repairs.items():
        attempted.setdefault(repo, set()).update(numbers)
    report["repair_attempted"] = {repo: sorted(numbers, key=int) for repo, numbers in attempted.items()}
    state.setdefault("health", {})[name] = report
    persist(state)
    return counts, report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--day-zero", required=True)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--backfill", action="store_true", help="Rescan updates from day zero.")
    export = parser.add_mutually_exclusive_group()
    export.add_argument("--export-records", action="store_true", help="Emit retained delivery records to a private destination.")
    export.add_argument("--export-health", action="store_true", help="Emit retained collection health reports privately.")
    args = parser.parse_args(argv)
    try:
        path = args.state_dir.absolute()
        with locked_directory(path) as fd:
            now = datetime.now(timezone.utc).replace(microsecond=0)
            state = read_state(fd)
            if state is not None:
                if now >= stored_expiry(state):
                    save_state(path, fd, dict(schema_version=1, window=state["window"], repositories={}, expired=True))
                    print("[]" if args.export_records else "{}" if args.export_health else '{"status":"retention_expired"}')
                    return 0
            local_protocol = read_private_json(fd, "protocol.json", max_bytes=BASE.MAX_INPUT_FILE_BYTES)
            local_catalog = read_private_json(fd, "catalog.json", max_bytes=BASE.MAX_INPUT_FILE_BYTES)
            protocol = OBS.validate_protocol(
                local_protocol if local_protocol is not None
                else json.loads((ROOT / "policy/observation-protocol.json").read_text()),
                catalog=local_catalog if local_catalog is not None
                else json.loads((ROOT / "policy/catalog.json").read_text()),
            )
            repos = protocol["enrolled_repositories"]["repositories"]
            window = _window(protocol, args.day_zero)
            if state is None and now >= parse_ts(window["expires_at"]):
                save_state(path, fd, dict(schema_version=1, window=window, repositories={}, expired=True))
                print("[]" if args.export_records else "{}" if args.export_health else '{"status":"retention_expired"}')
                return 0
            if state is None:
                state = new_state(window, repos)
            elif state["window"] != window:
                raise CollectionError("state_window_or_version_mismatch")
            if not isinstance(state.get("repositories"), dict):
                raise CollectionError("invalid_state_repositories")
            if set(state["repositories"]) - set(repos):
                raise CollectionError("state_enrollment_mismatch")
            missing_collectors = set(repos) - set(state["repositories"])
            unverified_collectors = missing_collectors | {
                repo for repo, bucket in state["repositories"].items()
                if isinstance(bucket, dict) and bucket.get("enrollment_history_missing") is True
            }
            if args.export_records or args.export_health:
                unreadable = {repo for repo, bucket in state["repositories"].items()
                              if not LEDGER.readable_repository(bucket, window, now, parse_ts)}
                blockers = {}
                for repo, bucket in state["repositories"].items():
                    if repo in unreadable:
                        continue
                    damaged = LEDGER.repository_integrity(
                        repo, bucket, window, BASE.record_digest, valid_capture, parse_ts).unresolved_history
                    if damaged:
                        blockers[repo] = sorted(damaged, key=int)
                if args.export_records:
                    if unverified_collectors:
                        raise CollectionError("state_enrollment_history_not_verified")
                    if unreadable:
                        raise CollectionError("state_repository_history_not_verified")
                    if blockers:
                        raise CollectionError("state_pull_history_not_verified")
                    print(json.dumps([item["record"] for repo in state["repositories"].values()
                                      for item in repo["pulls"].values()], sort_keys=True))
                    return 0
                health, verified = HEALTH.verified_history(state.get("health", {}), parse_ts)
                if not verified:
                    health["checkpoint_history_not_verified"] = True
                if blockers:
                    health["current_integrity_blockers"] = blockers
                if unverified_collectors or unreadable:
                    health["current_repository_history_blockers"] = sorted(unverified_collectors | unreadable)
                print(json.dumps(health, sort_keys=True))
                return 0
            if missing_collectors:
                for repo, bucket in new_state(window, sorted(missing_collectors))["repositories"].items():
                    state["repositories"][repo] = dict(bucket, enrollment_history_missing=True)
                state["missing_collectors"] = sorted(missing_collectors | set(state.get("missing_collectors", [])))
            labels = {item["name"] for item in json.loads((ROOT / "labels.json").read_text())["labels"]}
            inventory = read_private_json(fd, "inventory.json", max_bytes=BASE.MAX_INPUT_FILE_BYTES)
            if inventory is None:
                inventory = INV.collect_inventory(INV.GhApiClient(), owner=next(iter(repos)).split("/")[0], repos=sorted(repos))
            central = {}

            def fetch(repo, number):
                if repo not in central:
                    central[repo] = BASE.REV.resolve_review_bot(repo)
                return BASE.collect_pr_live(repo, number, inventory=inventory, central_reviewer=central[repo],
                                            include_collection_evidence=True)

            counts, report = collect_with_health(state, protocol, inventory, labels, now, fetch, updated_pulls,
                                                 lambda current: save_state(path, fd, current), backfill=args.backfill)
            if report is not None and report["blockers"]:
                counts["repositories_with_health_blockers"] = len(report["blockers"])
            print(json.dumps(dict(counts), sort_keys=True))
            blocked = (counts["repositories_with_unreadable_history"]
                       or counts["checkpoint_history_not_verified"]
                       or any(bucket["failed"] for bucket in state["repositories"].values())
                       or bool(report and report["blockers"]))
            return 2 if blocked else 0
    except CollectionError as exc:
        print(str(exc), file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError, OBS.ProtocolError):
        print("collector_configuration_or_state_error", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
