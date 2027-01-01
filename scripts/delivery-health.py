"""Independent, read-only checks for the prospective delivery collector."""

from collections import Counter, defaultdict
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
    schedule = [("day_zero", start)]
    schedule.extend((f"week_{day // 7}", start + timedelta(days=day)) for day in (7, 14, 21, 28))
    schedule.append(("window_close", end))
    due = {name: fmt(at) for name, at in schedule if at <= now}
    if not due:
        return None
    name = next(reversed(due))
    previous = state.get("health", {}).get(name, {})
    if previous.get("status") == "complete":
        return None
    missed = [key for key in due if key != name and key not in state.get("health", {})]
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


def _observed_starts(pulls, cutoff, inclusive, parse):
    observed = {}
    for number, entry in pulls.items():
        at = parse(entry.get("start_at"))
        if (entry["eligibility"] in {"eligible", "observed_non_primary"} and at is not None
                and (at < cutoff or (inclusive and at == cutoff))):
            observed[number] = entry["start_at"]
    return observed


def _record_gaps(entry, bucket, base, validate_capture):
    record = entry["record"]
    gaps = set()
    if base.record_digest(record) != record.get("record_digest"):
        gaps.add("record_digest")
    authorship = record["authorship"]
    if authorship.get("witness_digest") and authorship.get("body_digest") != authorship["witness_digest"]:
        gaps.add("provenance_digest")
    ref = record["policy"].get("ref")
    if ref and not any(snapshot.get("ref", {}).get("digest") == ref["digest"] for snapshot in bucket["policy"]):
        gaps.add("policy_snapshot")
    for key, milestone in entry["follow_up"].items():
        if milestone.get("captured_at") and not validate_capture(entry, key):
            gaps.add("follow_up_capture")
    return sorted(gaps)


def _count_cohort(cohorts, entry, repo_config, protocol, cutoff, inclusive, obs, parse):
    record = entry["record"]
    normalized = obs._normalize_record(record, protocol, 0)
    start = max(at for at in (parse(entry["start_at"]), parse(normalized["non_draft_at"])) if at)
    terminal = parse(record["pr"]["merged_at"] or record["pr"]["closed_at"])
    if terminal and terminal < cutoff:
        cutoff, inclusive = terminal, True

    def in_scope(row):
        at = parse(row["submitted"])
        return at and start <= at and (at < cutoff or (inclusive and at == cutoff))

    reviews = [row for row in record["review_evidence"]["entries"] if in_scope(row)]
    candidate_model = sorted({row["succeeded_model"] for row in reviews if row.get("succeeded_model")})
    model = candidate_model[0] if len(candidate_model) == 1 else "unknown"
    key = (repo_config["category"], normalized["scope_bucket"], normalized["risk_tier"], model)
    counts = cohorts[key]
    counts["starts"] += 1
    if not any(start <= at and (at < cutoff or (inclusive and at == cutoff)) for at in normalized["attributed_review_times"]):
        counts["attribution_unknown"] += 1
    expected_heads = {row["head"] for row in reviews
                      if row["actor"] == "custom" and row.get("benchmark") is True and row["head"]}
    copilot_heads = {row["head"] for row in reviews if row["actor"] == "copilot-pull-request-reviewer[bot]"}
    if expected_heads:
        counts["pairs_observed_assigned"] += 1
        paired = [row for row in reviews if row["head"] in expected_heads & copilot_heads and row["actor"] == "custom"]
        if any(row["current"] is True and row.get("provenance_status") == "present" for row in paired):
            counts["pairs_matched"] += 1
        elif paired or entry.get("source_failed"):
            counts["pair_coverage_unknown"] += 1
        else:
            counts["pair_attrition"] += 1
    else:
        counts["pair_assignment_unknown_or_not_selected"] += 1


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
        observed = _observed_starts(bucket["pulls"], cutoff, inclusive, parse)
        if source is None:
            defects["independent_enumeration_failed"] = True
        else:
            known = source["starts"]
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
            gaps = _record_gaps(entry, bucket, base, validate_capture)
            if gaps:
                digests[number] = gaps
            elif number in observed and primary:
                _count_cohort(cohorts, entry, config, protocol, cutoff, inclusive, obs, parse)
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
        "independent_total_is_lower_bound": any(source is None or source["unknown"] for source in independent.values()),
        "sample_size_risk": independent_total < minimums["min_eligible_starts_total"],
        "cohorts": cohort_report,
    }, repair
