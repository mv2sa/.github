"""Independent, read-only checks for the prospective delivery collector."""

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
import json
import subprocess


HEARTBEAT_LIMIT = timedelta(hours=12)
QUERY = """
query CollectionHealth($owner: String!, $name: String!, $after: String) {
  repository(owner: $owner, name: $name) {
    defaultBranchRef { name }
    pullRequests(first: 50, after: $after, states: [OPEN, CLOSED, MERGED], orderBy: {field: CREATED_AT, direction: DESC}) {
      pageInfo { hasNextPage endCursor }
      nodes {
        number createdAt closedAt mergedAt isDraft baseRefName changedFiles additions deletions
        author { __typename }
        labels(first: 100) { nodes { name } pageInfo { hasNextPage } }
        draftHistory: timelineItems(first: 1, itemTypes: [READY_FOR_REVIEW_EVENT, CONVERT_TO_DRAFT_EVENT]) {
          nodes { __typename ... on ReadyForReviewEvent { createdAt } ... on ConvertToDraftEvent { createdAt } }
        }
        baseHistory: timelineItems(first: 1, itemTypes: [BASE_REF_CHANGED_EVENT]) {
          nodes { ... on BaseRefChangedEvent { createdAt } }
        }
      }
    }
  }
}
"""


class EnumerationError(RuntimeError):
    """An incomplete GitHub enumeration, never a proof of zero eligible starts."""


def github_page(repo, cursor):
    owner, name = repo.split("/")
    argv = ["gh", "api", "graphql", "--hostname", "github.com", "-f", f"query={QUERY}",
            "-f", f"owner={owner}", "-f", f"name={name}"]
    if cursor is not None:
        argv.extend(("-f", f"after={cursor}"))
    try:
        response = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=True)
        document = json.loads(response.stdout)
        repository = document["data"]["repository"]
        if document.get("errors") or not isinstance(repository, dict):
            raise EnumerationError("independent_enumeration_unavailable")
        return repository
    except (subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError) as exc:
        raise EnumerationError("independent_enumeration_unavailable") from exc


def independent_start(pr, default_branch, protocol, start, cutoff, inclusive, obs, parse):
    created = parse(pr["createdAt"])
    if created is None or type(pr["isDraft"]) is not bool:
        raise EnumerationError("invalid_independent_pull")
    terminal = parse(pr["mergedAt"] or pr["closedAt"])
    if (terminal and terminal < start) or created > cutoff or (created == cutoff and not inclusive):
        return "outside_window", None
    transitions = pr["draftHistory"]["nodes"]
    if not isinstance(transitions, list) or any(not isinstance(row, dict) for row in transitions):
        raise EnumerationError("invalid_independent_draft_history")
    first = transitions[0] if transitions else None
    if first is not None and first["__typename"] == "ReadyForReviewEvent":
        ready = parse(first["createdAt"])
        if ready is None or ready < created:
            return "unknown_start", None
    elif first or not pr["isDraft"]:
        ready = created
    else:
        ready = None

    eligibility = protocol["eligible_starts"]
    assigned = created if protocol["window"]["eligible_start_timestamp_rule"] == "created_at_utc" else ready
    if assigned is None or (eligibility["require_non_draft_start_in_window"] and ready is None):
        return "draft_never_ready", None
    if assigned < start or assigned > cutoff or (assigned == cutoff and not inclusive):
        return "outside_window", None
    retargeted = pr["baseHistory"]["nodes"]
    base_unknown = not default_branch or bool(retargeted)
    labels = pr["labels"]
    if type(labels["pageInfo"]["hasNextPage"]) is not bool:
        raise EnumerationError("invalid_independent_labels")
    author = (pr["author"] or {}).get("__typename", "unknown").lower()
    record = {
        "labels": [entry["name"] for entry in labels["nodes"]],
        "pilot_or_synthetic": False, "author_type": "human" if author == "user" else author,
        "start_ambiguous": False, "draft_never_ready": ready is None,
        "non_draft_at": obs._fmt_utc_ts(ready) if ready else None, "eligible_start_at": obs._fmt_utc_ts(assigned),
        "is_default_base": None if base_unknown else pr["baseRefName"] == default_branch,
        "changed_files": pr["changedFiles"], "total_lines": pr["additions"] + pr["deletions"],
    }
    exclusion = obs.start_exclusion(record, eligibility, set(protocol["exclusions"]["excluded_labels"]),
                                    cutoff=cutoff, inclusive=inclusive)
    if exclusion:
        return exclusion, None
    if (eligibility["require_default_base_branch"] and base_unknown) or labels["pageInfo"]["hasNextPage"]:
        return "unknown_eligibility", None
    return "eligible", obs._fmt_utc_ts(assigned)


def enumerate_repository(repo, protocol, start, cutoff, inclusive, obs, parse, get_page=github_page):
    """Walk creation-ordered GraphQL pages, independent of REST update watermarks."""
    cursor = None
    cursors = set()
    seen = set()
    result = {"starts": {}, "unknown": set()}
    try:
        while True:
            data = get_page(repo, cursor)
            branch = (data["defaultBranchRef"] or {}).get("name")
            connection = data["pullRequests"]
            page = connection["pageInfo"]
            if not isinstance(connection["nodes"], list) or type(page["hasNextPage"]) is not bool:
                raise EnumerationError("invalid_independent_pagination")
            if cutoff < start:
                return result
            for row in connection["nodes"]:
                number = row["number"]
                if type(number) is not int or number <= 0 or number in seen:
                    raise EnumerationError("invalid_independent_pull")
                seen.add(number)
                outcome, at = independent_start(row, branch, protocol, start, cutoff, inclusive, obs, parse)
                if at:
                    result["starts"][str(number)] = at
                elif outcome in {"unknown_eligibility", "unknown_start"}:
                    result["unknown"].add(str(number))
            if not page["hasNextPage"]:
                return result
            after = page["endCursor"]
            if not isinstance(after, str) or not after or after in cursors or not connection["nodes"]:
                raise EnumerationError("invalid_independent_pagination")
            cursors.add(after)
            cursor = after
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        raise EnumerationError("invalid_independent_payload") from exc


def due_checkpoint(state, now, parse, fmt):
    start, end = parse(state["window"]["start"]), parse(state["window"]["end"])
    history = state.get("health", {})
    if now < start:
        previous = history.get("preflight", {})
        if previous.get("status") == "complete":
            return None
        return {"checkpoint": "preflight", "due_at": previous.get("due_at", fmt(now)), "missed_checkpoints": []}
    schedule = [("day_zero", start)]
    schedule.extend((f"week_{day // 7}", start + timedelta(days=day)) for day in (7, 14, 21, 28))
    schedule.append(("window_close", end))
    due = {name: fmt(at) for name, at in schedule if at <= now}
    if not due:
        return None
    name = next(reversed(due))
    previous = history.get(name, {})
    if previous.get("status") == "complete":
        return None
    missed = [key for key in due if key != name and key not in history]
    if history.get("preflight", {}).get("status") != "complete":
        missed.insert(0, "preflight")
    return {"checkpoint": name, "due_at": due[name], "missed_checkpoints": missed}


def collect_independent(state, protocol, now, obs, parse, enumerate_repo=enumerate_repository):
    start, end = parse(state["window"]["start"]), parse(state["window"]["end"])
    results = {}
    for repo in protocol["enrolled_repositories"]["repositories"]:
        try:
            results[repo] = enumerate_repo(repo, protocol, start, min(now, end), now < end, obs, parse)
        except EnumerationError:
            results[repo] = None
    return results


def heartbeat_gaps(state, now, parse):
    start = parse(state["window"]["start"])
    if now < start + HEARTBEAT_LIMIT:
        return []
    gaps = []
    for repo, bucket in state["repositories"].items():
        last = parse(bucket.get("last_success_at"))
        if last is None or now - last > HEARTBEAT_LIMIT:
            gaps.append(repo)
    return gaps


def _observed_starts(pulls, protocol, cutoff, inclusive, obs, parse, corrupt):
    observed = {}
    for number, entry in pulls.items():
        if number in corrupt:
            continue
        at = parse(entry.get("start_at"))
        if (entry["eligibility"] in {"eligible", "observed_non_primary"} and at is not None
                and (at < cutoff or (inclusive and at == cutoff))):
            norm = obs._normalize_record(entry["record"], protocol, 0)
            if not obs.readiness_exclusion(norm, protocol["eligible_starts"], cutoff, inclusive=inclusive):
                observed[number] = entry["start_at"]
    return observed


def _record_gaps(entry, bucket, *, record_failure, bad_capture):
    gaps = set()
    if record_failure:
        gaps.add(record_failure)
    else:
        record = entry["record"]
        authorship = record["authorship"]
        if authorship.get("witness_digest") and authorship.get("body_digest") != authorship["witness_digest"]:
            gaps.add("provenance_digest")
        ref = record["policy"].get("ref")
        if ref and not any(snapshot.get("ref", {}).get("digest") == ref["digest"] for snapshot in bucket["policy"]):
            gaps.add("policy_snapshot")
    if bad_capture:
        gaps.add("follow_up_capture")
    return sorted(gaps)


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


def _verified_refs(record, entry, outcome, cutoff, parse):
    evidence = record["review_evidence"]
    observed = parse(record["collected_at"])
    if entry.get("source_failed"):
        return None
    if outcome["state"] in {"closed", "merged"}:
        scope, field = ("at_merge", "merged_at") if outcome["state"] == "merged" else ("at_close", "closed_at")
        terminal = parse(outcome["at"])
        # A close without a merge commit has no independent historical base SHA.
        if terminal is None or (scope == "at_close" and observed != terminal):
            return None
        summary = evidence["at_merge_summary"]
        if summary["scope"] == scope and parse(record["pr"][field]) == terminal:
            return {(row["source"], row["id"]) for row in summary["final_revision_refs"] if row["current"] is True}
        return None
    # Matching revisions on either side of a cutoff do not establish its revision.
    if outcome["state"] != "open" or record["pr"]["state"] != "open" or observed != cutoff:
        return None
    return {(row["source"], row["id"]) for row in evidence["entries"] if row["current"] is True}


def _count_cohort(cohorts, entry, repo_config, protocol, cutoff, end, inclusive, obs, base, parse):
    record = entry["record"]
    normalized = obs._normalize_record(record, protocol, 0)
    start = parse(entry["start_at"])
    if protocol["eligible_starts"]["require_non_draft_start_in_window"] and normalized["non_draft_at"]:
        start = max(start, parse(normalized["non_draft_at"]))
    facts = normalized["collection_evidence"]
    outcome = obs.collection_outcome_at(normalized, facts, normalized["collected_at"], cutoff, inclusive=inclusive)
    # An interim open-PR measurement uses its own fresh snapshot. The fixed window
    # close still requires evidence at that instant, even when a later read agrees.
    observed = parse(normalized["collected_at"])
    if inclusive and outcome["state"] == "open" and observed is not None and cutoff <= observed < end:
        cutoff = observed
    refs = _verified_refs(record, entry, outcome, cutoff, parse)
    terminal = parse(outcome["at"])
    if terminal:
        cutoff, inclusive = terminal, True

    def in_scope(at):
        return at and start <= at and (at < cutoff or (inclusive and at == cutoff))

    reviews = [row for row in record["review_evidence"]["entries"] if in_scope(parse(row["submitted"]))]
    historical_native = []
    if outcome["state"] in {"closed", "merged"}:
        historical_native = [
            dict(row, source="review") for row in record["review_evidence"].get("dismissed_refs", [])
            if row["actor"] == "copilot-pull-request-reviewer[bot]" and in_scope(parse(row["submitted"]))
        ]
    candidate_model = sorted({row["succeeded_model"] for row in reviews if row.get("succeeded_model")})
    model = candidate_model[0] if len(candidate_model) == 1 else "unknown"
    key = (repo_config["category"], normalized["scope_bucket"], normalized["risk_tier"], model)
    counts = cohorts[key]
    counts["starts"] += 1
    native = [row for row in reviews if row["actor"] == "copilot-pull-request-reviewer[bot]"] + historical_native
    verified_native = {row["head"] for row in native if refs is not None and (row["source"], row["id"]) in refs}
    if not verified_native and not any(in_scope(at) for at in normalized["attributed_review_times"]):
        counts["attribution_unknown"] += 1
    def revision(row):
        return row["head"], row.get("base_ref"), row.get("base_sha")

    benchmarks = defaultdict(list)
    for row in reviews:
        if row["actor"] == "custom" and row.get("benchmark") is True and row["head"]:
            benchmarks[revision(row)].append(row)
    failed = {revision(row) for row in facts["benchmark_attempts"] if in_scope(parse(row["at"]))}
    assignments = set(benchmarks) | failed
    if not assignments:
        counts["pair_assignment_unknown_or_not_selected"] += 1
    for key in assignments:
        counts["pairs_observed_assigned"] += 1
        candidates = [row for row in benchmarks.get(key, [])
                      if row.get("provenance_status") == "present" and not base.REV._is_incomplete_row(row)]
        if refs is not None and key[0] in verified_native and any((row["source"], row["id"]) in refs for row in candidates):
            counts["pairs_matched"] += 1
        elif key in failed and not candidates:
            counts["pair_attrition"] += 1
        elif refs is None or any(row["head"] == key[0] for row in native) or entry.get("source_failed"):
            counts["pair_coverage_unknown"] += 1
        else:
            counts["pair_attrition"] += 1


def _confirmed_exclusion(entry, at, window, parse):
    if entry is None or entry["eligibility"] not in {
        "bot_authored", "non_default_base", "pilot_or_synthetic", "trivial_zero_diff",
    }:
        return False
    record = entry["record"]
    frozen = record["collection_evidence"].get("start", {})
    return (frozen.get("eligibility") == entry["eligibility"]
            and frozen.get("protocol_digest") == window["protocol_digest"]
            and frozen.get("window_start") == window["start"]
            and parse(frozen.get("at")) == parse(at))


def reconcile(state, protocol, independent, now, obs, base, validate_capture, parse, fmt):
    end = parse(state["window"]["end"])
    cutoff, inclusive = min(now, end), now < end
    blockers = {}
    unknown = Counter()
    cohorts = defaultdict(Counter)
    repair = {}
    independent_total = 0
    enrolled = protocol["enrolled_repositories"]["repositories"]
    stale = set(heartbeat_gaps(state, now, parse))
    for repo, config in enrolled.items():
        primary = config["primary_exchange_cohort"] or not protocol["eligible_starts"]["require_primary_exchange_cohort"]
        bucket = state["repositories"].get(repo)
        source = independent.get(repo)
        defects = {}
        if bucket is None:
            blockers[repo] = {"collector_missing": True}
            continue
        if repo in stale:
            defects["stale_collector"] = True
        if bucket.get("failed"):
            defects["collection_failed"] = True
        if bucket.get("enrollment_history_missing"):
            defects["repository_history_not_verified"] = True
        integrity = repository_integrity(repo, bucket, state["window"], base.record_digest, validate_capture, parse)
        corrupt, bad_captures, unverified_history = integrity.corrupt, integrity.bad_captures, integrity.unverified_history
        observed = _observed_starts(bucket["pulls"], protocol, cutoff, inclusive, obs, parse, corrupt)
        if source is None:
            defects["independent_enumeration_failed"] = True
        else:
            frozen_conflicts = {number for number, at in source["starts"].items()
                                 if number not in corrupt
                                 and _confirmed_exclusion(bucket["pulls"].get(number), at, state["window"], parse)}
            unknown["frozen_eligibility_conflicts"] += len(frozen_conflicts)
            known = {number: at for number, at in source["starts"].items() if number not in frozen_conflicts}
            if primary:
                independent_total += len(known)
            unknown["independent_eligibility"] += len(source["unknown"])
            missing = set(known) - set(observed)
            if missing:
                defects["missing_starts"] = sorted(missing, key=int)
                repair[repo] = missing
            mismatches = {number for number in known.keys() & observed.keys()
                          if parse(known[number]) != parse(observed[number])}
            if mismatches:
                defects["start_time_discrepancies"] = sorted(mismatches, key=int)
                repair.setdefault(repo, set()).update(mismatches)
            # A record frozen before a later label/scope change need not match current metadata.
            unknown["collector_starts_not_confirmed_independently"] += len(set(observed) - set(known))
        digests = {}
        for number, entry in bucket["pulls"].items():
            gaps = _record_gaps(entry, bucket, record_failure=corrupt.get(number), bad_capture=number in bad_captures)
            if number in integrity.bad_deadlines:
                gaps.append("follow_up_deadline")
            if number in unverified_history and number not in corrupt:
                gaps.append("unverified_history_after_digest_failure")
            if gaps:
                digests[number] = gaps
            elif number in observed and primary:
                _count_cohort(cohorts, entry, config, protocol, cutoff, end, inclusive, obs, base, parse)
        for number in unverified_history - set(bucket["pulls"]):
            digests[number] = ["unverified_history_after_digest_failure"]
        if digests:
            defects["digest_discrepancies"] = digests
        if defects:
            blockers[repo] = defects

    minimums = protocol["completeness_and_sample_size"]
    cohort_report = [
        {"policy_cohort": key[0], "scope_bucket": key[1], "risk_tier": key[2], "model_cohort": key[3],
         **counts, "sample_size_risk": counts["starts"] < minimums["min_eligible_starts_per_cohort"]}
        for key, counts in sorted(cohorts.items())
    ]
    return {
        "status": "blocked" if blockers else "complete",
        "evaluated_at": fmt(now),
        "reported_cutoff": fmt(cutoff),
        "blockers": blockers,
        "expected_unknowns": dict(unknown),
        "independent_primary_starts": independent_total,
        "independent_total_is_lower_bound": bool(unknown["frozen_eligibility_conflicts"]) or
        any(source is None or source["unknown"] for source in independent.values()),
        "sample_size_risk": independent_total < minimums["min_eligible_starts_total"] if now >= parse(state["window"]["start"]) else None,
        "cohorts": cohort_report,
    }, repair
