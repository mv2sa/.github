"""Project the existing exchange counter onto a frozen delivery interval."""

from __future__ import annotations

from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import runpy


COUNTER = runpy.run_path(str(Path(__file__).with_name("review-exchanges.py")))
REVIEW_EVIDENCE = runpy.run_path(str(Path(__file__).with_name("review-evidence.py")))
REVIEWER = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,72}(?:\[bot\])?\Z")
SOURCES = frozenset({"review", "comment", "dismissed", "failure", "invalid"})
FAILURE_CATEGORY = re.compile(r"[a-z][a-z0-9_-]{0,39}\Z")


def project(evidence, failures, scope_verified, review_sources_available, has_privacy_leak):
    """Keep stable IDs and measurement fields. No source text or reviewed paths."""
    rows = []
    def safe_text(value, limit=256):
        return value if (isinstance(value, str) and len(value) <= limit and value.isprintable()
                         and not has_privacy_leak(value)) else None

    for key, source in (("evidence", None), ("dismissedReviews", "dismissed"), ("failures", "failure"),
                        ("invalid", "invalid")):
        for item in evidence.get(key, []):
            actor = item.get("actor")
            if not isinstance(actor, str) or not REVIEWER.fullmatch(actor) or has_privacy_leak(actor):
                actor = "unknown"
            route = item.get("route") or {}
            bound = scope_verified(item) if source is None and item.get("source") == "comment" else False
            rows.append({
                "source": source or item["source"],
                "id": item.get("id") if type(item.get("id")) is int and item["id"] > 0 else None,
                "actor": actor.lower(), "head": safe_text(item.get("head"), 40),
                "base": safe_text(item.get("base")), "baseSha": safe_text(item.get("baseSha"), 40),
                "submitted": safe_text(item.get("submitted"), 64),
                "state": safe_text(item.get("state"), 40), "coverage": safe_text(item.get("coverage"), 16),
                "kind": safe_text(item.get("kind"), 40),
                "failure_category": safe_text(item.get("kind"), 40) if source == "failure" else None,
                **({"edit_status_unavailable": True} if source == "invalid"
                    and item.get("reason") == "comment_edit_status_unavailable" and not item.get("editedAt") else {}),
                "advisory": item.get("advisory") if type(item.get("advisory")) is bool else None,
                "benchmark": item.get("benchmark") if type(item.get("benchmark")) is bool else None,
                "round": item.get("round") if type(item.get("round")) is int else None,
                "mode": safe_text(item.get("mode"), 16),
                "trigger": safe_text(item.get("trigger"), 32),
                "scope_verified": bound,
                "route": ({"status": "present", "attempts": [{"outcome": a.get("outcome")}
                           for a in route.get("attempts", [])], "fallback": route.get("fallback")}
                          if route.get("status") == "present" else None),
                "model_cohort": (safe_text(_model_name(route.get("succeeded")), 100)
                                 if route.get("status") == "present" else "unknown"),
            })
    for failure in failures:
        rows.append({
            "source": "failure", "actor": "custom",
            "id": failure["id"] if type(failure["id"]) is int and failure["id"] > 0 else None,
            "head": safe_text(failure["head"], 40), "base": safe_text(failure["base"]),
            "baseSha": safe_text(failure["baseSha"], 40), "submitted": safe_text(failure["submitted"], 64),
            "failure_category": safe_text(failure["category"], 40),
        })
    return {"version": 1, "source_complete": review_sources_available,
            "rows": sorted(rows, key=_row_order)}


def _row_order(row):
    return row.get("submitted") or "", row["source"], row.get("id") or 0, json.dumps(row, sort_keys=True)


def retain_history(previous, fresh):
    """Keep departed reviews as unresolved evidence, never restore their verdict."""
    if not fresh or fresh.get("version") != 1 or not previous or previous.get("version") != 1:
        return
    ids = {_source_id(row) for row in fresh["rows"]}
    invalid_ids = {identifier for kind, identifier in ids if kind == "invalid"}
    # A parsed native dismissal or newly invalid App comment supersedes its previous result.
    for source, invalidation in (("review", "dismissed"), ("comment", "invalid")):
        ids.update((source, identifier) for kind, identifier in tuple(ids) if kind == invalidation)
    prior_signatures = _signatures(previous["rows"])
    fresh_signatures = _signatures(fresh["rows"])
    verified_rereads = {(row["id"], row["submitted"]) for row in fresh["rows"]
                       if row["source"] == "comment" and type(row["id"]) is int and row["submitted"]
                       and row.get("scope_verified") is True and row["id"] not in invalid_ids
                       and len(fresh_signatures[_source_id(row)]) == 1}
    existing = {json.dumps(row, sort_keys=True) for row in fresh["rows"]}

    def retain(candidate):
        key = json.dumps(candidate, sort_keys=True)
        if key not in existing:
            existing.add(key)
            fresh["rows"].append(candidate)

    for row in previous["rows"]:
        source, identifier = row.get("source"), row.get("id")
        identity = _source_id(row)
        old = prior_signatures.get(identity, set())
        new = fresh_signatures.get(identity, set())
        if row.get("retained_conflict") is True or len(old) > 1 or (old and new and old != new):
            # Keep one canonical conflict observation per original identity and time.
            # Do not compare its quarantine flag with future source payloads.
            retain(dict(row, retained_conflict=True, scope_verified=False))
            continue
        if identity in ids:
            # A previously conflicting source identity remains disputed on a later read.
            continue
        if (source == "invalid" and row.get("edit_status_unavailable") is True
                and (identifier, row.get("submitted")) in verified_rereads):
            continue  # A fresh trusted read supplied the status that was unavailable before.
        retain(dict(row, scope_verified=False, missing_on_read=True))
    fresh["rows"].sort(key=_row_order)


def _source_id(row):
    source = row.get("source")
    if source == "failure":
        source = f"{COUNTER['_failure_source'](row, True)}_failure"
    return source, row.get("id")


def _signatures(rows):
    signatures = defaultdict(set)
    for row in rows:
        source, identifier = _source_id(row)
        if isinstance(source, str) and type(identifier) is int and identifier > 0 and not row.get("retained_conflict"):
            payload = {key: value for key, value in row.items() if key not in ("scope_verified", "missing_on_read")}
            signatures[(source, identifier)].add(json.dumps(payload, sort_keys=True))
    return signatures


def _model_name(model):
    if not isinstance(model, dict):
        return "unknown"
    provider, name, effort = (model.get(key) for key in ("provider", "model", "effort"))
    if not all(isinstance(value, str) and value != "unknown" for value in (provider, name, effort)):
        return "unknown"
    label = f"{provider}/{name}#{effort}"
    return label if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_./:+@#-]{0,99}", label) else "unknown"


def ledger_digest_matches(record):
    stable = {key: value for key, value in record.items() if key not in (
        "record_digest", "collected_at", "first_observed_at", "last_observed_at", "source_watermark",
    )}
    return REVIEW_EVIDENCE["digest12"](stable) == record.get("record_digest")


def expectation_key(record):
    frozen = (record.get("collection_evidence") or {}).get("start")
    identity = record.get("record_id")
    if isinstance(identity, str) and isinstance(frozen, dict) and all(
        isinstance(frozen.get(key), str) for key in ("window_start", "protocol_digest", "at")
    ):
        return identity, frozen["window_start"], frozen["protocol_digest"], frozen["at"]
    return None


def evaluate(record, normalized, outcome, start, cutoff, *, inclusive, expected=None):
    """Count observed pairs only; a verified expected reviewer set is required for PR credit."""
    data = (record.get("collection_evidence") or {}).get("review_exchange")
    if (not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] != 1
            or not isinstance(data.get("rows"), list) or start is None):
        return None
    if any(not isinstance(row, dict) or not isinstance(row.get("source"), str) or row["source"] not in SOURCES
           or not isinstance(row.get("actor"), str) or not REVIEWER.fullmatch(row["actor"])
           for row in data["rows"]):
        return None
    timestamp = COUNTER["_timestamp"]
    terminal_at = timestamp(outcome["at"])
    state = outcome["state"]
    pr = record["pr"]
    observed_at = timestamp(data.get("revision_observed_at"))
    head_at_cutoff = normalized["head_sha"] if (
        state == "merged" or observed_at == timestamp(record.get("collected_at")) == (terminal_at or cutoff)
    ) else None
    # The current base only identifies the target after the last known retarget.
    retargets = [timestamp(event.get("at")) for event in normalized["collection_evidence"]["lifecycle"]
                 if event["kind"] == "base_ref_changed"]
    base_ref = pr.get("base_ref")

    def binds_current_base(at):
        return (at is not None and isinstance(base_ref, str) and base_ref not in ("", "unknown")
                and all(change is not None and change < at for change in retargets))

    if not binds_current_base(terminal_at or cutoff):
        head_at_cutoff = None
    if state == "merged":
        merge = record.get("merge", {})
        base = merge.get("merge_base_sha") if merge.get("merge_base_verified") is True else None
    else:
        base = pr.get("base_sha") if head_at_cutoff else None
    final_revision = (head_at_cutoff, base_ref, base) if head_at_cutoff else None

    def inside(row):
        at = timestamp(row.get("submitted"))
        if at is None:
            return True  # Unordered evidence cannot safely grant positive credit.
        return (start <= at and (terminal_at is None or at < terminal_at)
                and (at < cutoff or (inclusive and at == cutoff)))

    review_rows, failed = [], []
    projected = [row for row in data["rows"] if isinstance(row, dict) and inside(row)]
    actual_models: dict[str, set[str]] = {}
    not_timestamped = any(timestamp(row.get("submitted")) is None for row in projected)
    # Timestamped invalid reports flow to the counter at their own position in the history.
    data_complete = data.get("source_complete") is True and not not_timestamped
    signatures = _signatures(projected)
    for row in projected:
        actor = row["actor"]
        source = row.get("source")
        identity = _source_id(row) if type(row.get("id")) is int else None
        disputed = row.get("retained_conflict") is True or len(signatures.get(identity, ())) > 1
        if source == "failure":
            category = row.get("failure_category")
            failed.append(dict(row, retained_conflict=disputed, failure_category=(
                category if isinstance(category, str) and FAILURE_CATEGORY.fullmatch(category) else "unknown"
            )))
            continue
        if not disputed and (row.get("benchmark") is True or row.get("advisory") is True):
            continue
        # Native reports only bind the head; an unverified or disappeared report cannot decide a pair.
        # The comparison attests the files, not the PR's historical target branch.
        scoped = (row.get("scope_verified") is True and data_complete and source == "comment"
                  and row.get("base") == base_ref and binds_current_base(timestamp(row.get("submitted")))
                  and not disputed and not row.get("missing_on_read"))
        counter_source = {"dismissed": "review", "invalid": "comment"}.get(source, source)
        review_rows.append(dict(row, source=counter_source, scope_verified=scoped, retained_conflict=disputed,
                                benchmark=False if disputed else row.get("benchmark"),
                                advisory=False if disputed else row.get("advisory")))
        label = row.get("model_cohort")
        if isinstance(label, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_./:+@#-]{0,99}", label):
            actual_models.setdefault(actor, set()).add(label)

    result = COUNTER["analyze"]([{
        "repo": normalized["repo"], "number": normalized["pr_number"],
        "head": normalized["head_sha"], "state": state,
        "merged": state == "merged", "mergedAt": outcome["at"] if state == "merged" else None,
        "closedAt": outcome["at"] if state == "closed" else None,
        "evidence": review_rows, "failures": failed,
        "observation_final_revision": final_revision,
    }], require_scope=True)
    pairs = result["pairs"]
    reviewers = []
    for pair in pairs:
        actor = pair["reviewer"]
        clean = pair["first_clean"] or {}
        models = actual_models.get(actor, set())
        reviewers.append({
            "reviewer": actor, "model_cohort": next(iter(models)) if len(models) == 1 else "unknown",
            "head_sha": head_at_cutoff if pair["final_coverage"] == "covered" else None,
            "scope_verified": pair["final_coverage"] == "covered",
            "first_pass_clean": pair["first_pass_clean"], "first_clean_achieved": pair["eventual_clean"],
            "first_clean_at": clean.get("submitted"), "substantive_exchanges": pair["correction_exchange_count"],
            "final_coverage_invalidated": bool(clean and pair["final_coverage"] in ("invalidated_by_revision", "needs_changes")),
        })

    # Only a trusted, window-bound policy source can fill the expected set. A review,
    # current rule, or assignment receipt alone does not prove historical exclusivity.
    scoped = None
    expected_names = expected
    if (len(reviewers) == 1 and expected_names == [reviewers[0]["reviewer"]]
            and data_complete and normalized["head_sha"] is not None
            and reviewers[0]["first_clean_achieved"] is not None
            and reviewers[0]["substantive_exchanges"] is not None):
        scoped = reviewers[0]
    diagnostics: Counter[str] = Counter()
    failure_categories: Counter[str] = Counter()
    for pair in pairs:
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
    return scoped, reviewers, diagnostics, failure_categories
