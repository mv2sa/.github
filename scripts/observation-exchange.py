"""Join sanitized review evidence to the frozen observation interval."""

from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path
import re
import runpy


COUNTER = runpy.run_path(str(Path(__file__).with_name("review-exchanges.py")))
EVIDENCE = runpy.run_path(str(Path(__file__).with_name("observation-review-evidence.py")))
FAILURE_CATEGORY = re.compile(r"[a-z][a-z0-9_-]{0,39}\Z")


def expectation_key(record):
    frozen = (record.get("collection_evidence") or {}).get("start")
    identity = record.get("record_id")
    if isinstance(identity, str) and isinstance(frozen, dict) and all(
        isinstance(frozen.get(key), str) for key in ("window_start", "protocol_digest", "at")
    ):
        return identity, frozen["window_start"], frozen["protocol_digest"], frozen["at"]
    return None


def evaluate(record, normalized, outcome, start, cutoff, *, inclusive, expected=None, include_undated=True):
    """Count observed pairs; only verified sole-reviewer expectations can supply a PR result."""
    if start is None:
        return None

    timestamp = COUNTER["_timestamp"]
    terminal_at = timestamp(outcome["at"])
    final_at = min(cutoff, terminal_at) if terminal_at is not None else cutoff
    collected_at = timestamp(record.get("collected_at"))
    retargets = [event.get("at") for event in normalized["collection_evidence"]["lifecycle"]
                 if event["kind"] == "base_ref_changed"]
    using_frozen = collected_at is None or collected_at > cutoff
    if using_frozen:
        frozen = record.get("frozen")
        if not isinstance(frozen, dict) or timestamp(frozen.get("cutoff")) != cutoff:
            return None
        record = frozen
        collected_at = timestamp(record.get("collected_at"))
        if collected_at is None or collected_at > cutoff or not isinstance(record.get("retargets"), list):
            return None
        retargets = record["retargets"]

    data = record.get("projection")
    rows = EVIDENCE["rows_at"](data, final_at, inclusive=inclusive and terminal_at != final_at)
    if rows is None:
        return None
    state = outcome["state"]
    observed_at = timestamp(data.get("revision_observed_at"))
    retargets = [timestamp(at) for at in retargets]
    base_ref = record.get("base_ref")
    head = record.get("head_sha")

    def binds_current_base(at):
        return (at is not None and isinstance(base_ref, str) and base_ref not in ("", "unknown")
                and all(change is not None and change < at for change in retargets))

    revision_witnessed = (state == "merged" and collected_at >= final_at) or observed_at == collected_at == final_at
    head_at_cutoff = head if revision_witnessed and binds_current_base(final_at) else None
    if state == "merged":
        base = record.get("merge_base_sha") if record.get("merge_base_verified") is True else None
    else:
        base = record.get("base_sha")
    final_revision = (head_at_cutoff, base_ref, base) if head_at_cutoff else None

    def inside(row):
        at = timestamp(row.get("submitted"))
        if at is None:
            return include_undated  # Strict scoring retains unordered rows so they can withhold an outcome.
        return (start <= at and (terminal_at is None or at < terminal_at)
                and (at < cutoff or (inclusive and at == cutoff)))

    production = EVIDENCE["production_rows"]([row for row in rows if inside(row)])
    # A still-open interim report can show earlier evidence. A final result needs a read through its horizon.
    interim_open = inclusive and terminal_at is None and not using_frozen
    source_complete = (data.get("source_complete") is True
                       and (interim_open or collected_at >= final_at)
                       and all(timestamp(row.get("submitted")) is not None for row in production))
    reviews, failures = [], []
    models = defaultdict(set)
    for row in production:
        source = EVIDENCE["platform_source"](row)
        if row["source"] == "failure":
            category = row.get("failure_category")
            failures.append(dict(row, source=source, failure_category=(
                category if isinstance(category, str) and FAILURE_CATEGORY.fullmatch(category) else "unknown"
            )))
            continue
        scoped = (source_complete and row["source"] == "comment" and row.get("scope_verified") is True
                  and row.get("base") == base_ref and binds_current_base(timestamp(row.get("submitted")))
                  and not row.get("retained_conflict") and not row.get("missing_on_read"))
        reviews.append(dict(row, source=source, scope_verified=scoped))
        label = row.get("model_cohort")
        if isinstance(label, str) and EVIDENCE["MODEL_COHORT"].fullmatch(label):
            models[row["actor"]].add(label)

    pairs = COUNTER["analyze"]([{
        "repo": normalized["repo"], "number": normalized["pr_number"],
        "head": head, "state": state,
        "merged": state == "merged", "mergedAt": outcome["at"] if state == "merged" else None,
        "closedAt": outcome["at"] if state == "closed" else None,
        "evidence": reviews, "failures": failures, "observation_final_revision": final_revision,
    }], require_scope=True)["pairs"]

    reviewers = []
    diagnostics, failure_categories = Counter(), Counter()
    for pair in pairs:
        actor = pair["reviewer"]
        clean = pair["first_clean"] or {}
        covered = pair["final_coverage"] == "covered"
        reviewers.append({
            "reviewer": actor, "model_cohort": next(iter(models[actor])) if len(models[actor]) == 1 else "unknown",
            "head_sha": head_at_cutoff if covered else None, "scope_verified": covered,
            "first_pass_clean": pair["first_pass_clean"], "first_clean_achieved": pair["eventual_clean"],
            "first_clean_at": clean.get("submitted"), "substantive_exchanges": pair["correction_exchange_count"],
            "final_coverage_invalidated": bool(clean and pair["final_coverage"] in ("invalidated_by_revision", "needs_changes")),
        })
        diagnostics["observed_starts"] += 1
        diagnostics["failed_attempts"] += pair["failed_review_attempts"]
        diagnostics["unknown_outcomes"] += pair["eventual_clean"] is None
        diagnostics["unknown_retry_history"] += pair["provider_retry_status"] == "unknown"
        diagnostics["conflicting_pairs"] += pair["conflicting_duplicate_evidence"]
        diagnostics["duplicate_events"] += pair["duplicate_evidence_removed"]
        diagnostics["known_provider_retries"] += pair["provider_retry_attempts"]
        diagnostics["known_failed_provider_attempts"] += pair["failed_provider_attempts"]
        diagnostics["first_clean_final_revision_unknown"] += (pair["eventual_clean"] is True
                                                              and pair["final_coverage"] == "unknown")
        failure_categories.update(pair["failure_categories"])

    primary = None
    if (len(reviewers) == 1 and expected == [reviewers[0]["reviewer"]]
            and source_complete and head is not None
            and reviewers[0]["first_clean_achieved"] is not None
            and reviewers[0]["substantive_exchanges"] is not None):
        primary = reviewers[0]
        if "source_record_complete" in record:
            primary = dict(primary, source_record_complete=record["source_record_complete"] is True)
    return primary, reviewers, diagnostics, failure_categories
