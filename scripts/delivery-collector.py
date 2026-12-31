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
parse_ts, fmt_ts = BASE.parse_ts, BASE.fmt_ts
ROOT = Path(__file__).resolve().parents[1]
OVERLAP = timedelta(days=2)
LIFECYCLE_GRACE = timedelta(days=90)
RETENTION_GRACE = timedelta(days=7)
PAGE_SIZE = 100


class CollectionError(RuntimeError):
    """A machine-readable failure code safe to surface outside the private ledger."""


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
        if gap["reason"] == "not_found" and str(gap["field"]).startswith("check_runs:"):
            # GitHub can no longer resolve an old force-pushed revision; retain the explicit gap.
            continue
        if gap["reason"] in {"api_error", "gh_exec_error", "api_timeout", "invalid_json", "forbidden", "not_found"}:
            return True
    return not record["collection_evidence"]["timeline_available"]


def preserve_history(previous, record):
    """Latest fetched state may reopen a PR; union historical references, not old verdicts."""
    latest = BASE._merge_historical_refs(previous, record)
    latest["source_watermark"] = list(BASE._raw_source_watermark(record))
    old = previous["collection_evidence"]
    new = latest["collection_evidence"]
    # No title, text, or arbitrary GitHub payload becomes a historical key.
    for field in ("lifecycle", "checkpoints"):
        unique = {json.dumps(item, sort_keys=True): item for item in old[field] + new[field]}
        new[field] = sorted(unique.values(), key=lambda item: (item["at"] or "", item["id"] or 0))
    current_refs = {(row["source"], row["id"], row["head"]) for row in record["review_evidence"]["entries"]}
    for revision in latest["revisions"]:
        for ref in revision["review_refs"]:
            if not revision["is_final"] or (ref["source"], ref["id"], revision["head_sha"]) not in current_refs:
                ref["current"] = False
    return latest


def _eligible_status(start, kind, record, repo_config, excluded):
    pr = record["pr"]
    if kind == "unknown":
        return "unknown_start"
    if not start:
        return kind
    if set(pr["labels"]) & excluded:
        return "pilot_or_synthetic"
    if pr["author_type"].lower() in {"bot", "mannequin"}:
        return "bot_authored"
    default = record["repository"]["default_branch"]
    if default == "unknown" or pr["base_ref"] == "unknown":
        return "unknown_base"
    if default != pr["base_ref"]:
        return "non_default_base"
    if pr["changed_files"] == 0 or pr["additions"] == pr["deletions"] == 0:
        return "trivial_zero_diff"
    return "eligible" if repo_config["primary_exchange_cohort"] else "observed_non_primary"


def save_observation(prior, record, window, repo_config, excluded, now):
    if prior is not None:
        record = preserve_history(prior["record"], record)
    first, kind = review_start(record)
    if prior is None:
        created = parse_ts(record["pr"]["created_at"])
        start, end = parse_ts(window["start"]), parse_ts(window["end"])
        if first and not start <= parse_ts(first) < end:
            return None
        if not first and created and (created >= end or (created < start and kind == "draft_never_ready")):
            return None
    else:
        if kind == "unknown" and prior["start_at"] is not None:
            first, kind = prior["start_at"], prior["start_kind"]

    pr = record["pr"]
    status = _eligible_status(first, kind, record, repo_config, excluded)
    if first and parse_ts(first) < parse_ts(window["start"]):
        status = "historical_feasibility"
    elif first and parse_ts(first) >= parse_ts(window["end"]):
        status = "post_window"
    elif prior and prior["start_at"] == first and prior["eligibility"] in {
        "eligible", "observed_non_primary", "non_default_base", "bot_authored",
        "trivial_zero_diff", "pilot_or_synthetic",
    }:
        status = prior["eligibility"]
    elif first and any(event["kind"] == "base_ref_changed" and event["at"] and event["at"] >= first
                       for event in record["collection_evidence"]["lifecycle"]):
        status = "unknown_base"
    if first and kind == "ready_for_review":
        pr["ready_for_review_at"] = first
    pr["review_start_kind"] = kind
    facts = record["collection_evidence"]
    facts["start"] = {
        "eligibility": status, "at": first, "protocol_digest": window["protocol_digest"],
        "window_start": window["start"],
    }
    checkpoints = facts["checkpoints"]
    latest_approval = max((entry["submitted"] or "" for entry in record["review_evidence"]["entries"]
                           if entry["actor"] == "custom" and entry["state"] == "approved"
                           and entry["current"] is True and not entry["advisory"]), default="")
    capped = any(
        item["head"] == pr["head_sha"] and item["base_ref"] == pr["base_ref"]
        and item["base_sha"] is not None and item["base_sha"] == pr["base_sha"]
        and (item["at"] or "") > latest_approval for item in checkpoints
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
        "draft": pr["draft"],
    }
    record["observation"] = {"convergence_cap_reached": bool(checkpoints)}
    record["first_observed_at"] = (prior or {}).get("record", {}).get("first_observed_at") or fmt_ts(now)
    record["last_observed_at"] = fmt_ts(now)
    record["record_digest"] = BASE.record_digest(record)
    observations = list(prior["observations"]) if prior else []
    if not observations or any(observations[-1][key] != value for key, value in outcome.items()):
        observations.append(dict(outcome, observed_at=fmt_ts(now)))

    follow_up, captures = {}, {}
    old_captures = (prior or {}).get("captures", {})
    if pr["merged"] and parse_ts(pr["merged_at"]) <= parse_ts(window["lifecycle_until"]):
        for days in window["follow_up_days"]:
            due = parse_ts(pr["merged_at"]) + timedelta(days=days)
            old = (prior or {}).get("follow_up", {}).get(str(days), {})
            digest = old.get("record_digest")
            at = old.get("captured_at") if digest in old_captures else None
            if at:
                captures[digest] = old_captures[digest]
            if not at and now >= due and not source_failed(record):
                at = fmt_ts(now)
                digest = record["record_digest"]
                captures[digest] = record
            follow_up[str(days)] = {
                "due_at": fmt_ts(due), "captured_at": at,
                "record_digest": digest if at else None,
            }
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


def due_for_refresh(entry, now, *, lifecycle_pending):
    if lifecycle_pending and (entry["source_failed"] or entry["record"]["pr"]["state"] == "open"):
        return True
    return any(not item["captured_at"] and parse_ts(item["due_at"]) <= now for item in entry["follow_up"].values())


def collect(state, protocol, inventory, labels, now, fetch, enumerate_pulls, persist, *, backfill=False):
    window = state["window"]
    start = parse_ts(window["start"])
    enrolled = protocol["enrolled_repositories"]["repositories"]
    excluded = set(protocol["exclusions"]["excluded_labels"])
    retained_repos = {slug.lower() for slug in enrolled}
    retained_labels = labels | excluded
    counts = Counter()
    available_policy = {row["repo"].lower(): row for row in inventory["repositories"]}
    for repo, bucket in state["repositories"].items():
        policy = available_policy.get(repo.lower())
        failed = False
        if policy is not None:
            # Reuse the baseline's bounded policy projection, including the original inventory digest.
            joined = BASE.join_policy_reference(repo, {"base": {"ref": policy["default_branch"]}}, {}, inventory, [])
            joined.pop("_required_check_specs", None)
            history = bucket["policy"]
            if not history or history[-1]["ref"]["digest"] != joined["ref"]["digest"]:
                history.append(sanitize(joined))
            if any(item["reason"] in {"api_error", "parse_error", "forbidden", "unauthorized"}
                   for item in joined["inventory_unknowns"]):
                failed = True
                counts["repositories_with_partial_inventory"] += 1
        else:
            failed = True
            counts["repositories_without_inventory"] += 1

        checkpoint = parse_ts(bucket["scanned_through"])
        if checkpoint and checkpoint > now:
            raise CollectionError("collector_clock_regressed")
        pulls = bucket["pulls"]
        # Keep looking for missed in-window starts until the lifecycle grace period ends.
        cutoff = parse_ts(window["lifecycle_until"])
        should_scan = now >= start and (now <= cutoff or checkpoint is None or checkpoint < cutoff or backfill)
        numbers = {number for number, item in pulls.items() if due_for_refresh(item, now, lifecycle_pending=should_scan)}
        if should_scan:
            floor = start if backfill or checkpoint is None else max(start, checkpoint - OVERLAP)
            try:
                listed = enumerate_pulls(repo, floor)
                numbers.update(number for number, row in listed.items()
                               if number in pulls or parse_ts(row.get("created_at")) is None
                               or parse_ts(row["created_at"]) < parse_ts(window["end"]))
            except CollectionError:
                failed = True
                counts["failed_listings"] += 1

        for number in sorted(numbers, key=int):
            try:
                snapshot = fetch(repo, int(number))
            except (RuntimeError, OSError):
                failed = True
                counts["failed_pulls"] += 1
                continue
            record = private_record(snapshot, retained_repos, retained_labels)
            prior = pulls.get(number)
            if prior and (record["pr"]["updated_at"] or "") < (prior["record"]["pr"]["updated_at"] or ""):
                failed = True
                counts["stale_pulls"] += 1
                continue
            observed = parse_ts(record["collected_at"]) or now
            observation = save_observation(prior, record, window, enrolled[repo], excluded, observed)
            if source_failed(record):
                failed = True
                counts["partial_pulls"] += 1
            if observation is not None:
                pulls[number] = observation
                counts["retained_pulls"] += 1
        if not failed:
            bucket["last_success_at"] = fmt_ts(now)
            if should_scan:
                bucket["scanned_through"] = fmt_ts(now)
        bucket["last_attempt_at"] = fmt_ts(now)
        bucket["failed"] = failed
        persist(state)
    return counts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--day-zero", required=True)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--backfill", action="store_true", help="Rescan updates from day zero.")
    parser.add_argument("--export-records", action="store_true", help="Emit retained delivery records to a private destination.")
    args = parser.parse_args(argv)
    try:
        labels = {item["name"] for item in json.loads((ROOT / "labels.json").read_text())["labels"]}
        path = args.state_dir.absolute()
        with locked_directory(path) as fd:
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
            state = read_state(fd) or new_state(window, repos)
            if state.get("schema_version") != 1 or state.get("window") != window:
                raise CollectionError("state_window_or_version_mismatch")
            now = datetime.now(timezone.utc).replace(microsecond=0)
            if now >= parse_ts(window["expires_at"]):
                save_state(path, fd, dict(schema_version=1, window=window, repositories={}, expired=True))
                print("[]" if args.export_records else '{"status":"retention_expired"}')
                return 0
            if set(state["repositories"]) != set(repos):
                raise CollectionError("state_enrollment_mismatch")
            if args.export_records:
                print(json.dumps([item["record"] for repo in state["repositories"].values()
                                  for item in repo["pulls"].values()], sort_keys=True))
                return 0
            inventory = read_private_json(fd, "inventory.json", max_bytes=BASE.MAX_INPUT_FILE_BYTES)
            if inventory is None:
                inventory = INV.collect_inventory(INV.GhApiClient(), owner=next(iter(repos)).split("/")[0], repos=sorted(repos))
            central = {}

            def fetch(repo, number):
                if repo not in central:
                    central[repo] = BASE.REV.resolve_review_bot(repo)
                return BASE.collect_pr_live(repo, number, inventory=inventory, central_reviewer=central[repo],
                                            include_collection_evidence=True)

            counts = collect(state, protocol, inventory, labels, now, fetch, updated_pulls,
                             lambda current: save_state(path, fd, current), backfill=args.backfill)
            print(json.dumps(dict(counts), sort_keys=True))
            return 2 if any(bucket["failed"] for bucket in state["repositories"].values()) else 0
    except CollectionError as exc:
        print(str(exc), file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError, OBS.ProtocolError):
        print("collector_configuration_or_state_error", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
