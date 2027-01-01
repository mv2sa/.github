"""Sanitized review evidence for the prospective delivery ledger."""

from __future__ import annotations

from collections import defaultdict
import hashlib
import json
import re


VERSION = 1
REVIEWER = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,72}(?:\[bot\])?\Z")
SOURCES = frozenset({"review", "comment", "dismissed", "failure", "invalid"})
MODEL_COHORT = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_./:+@#-]{0,99}\Z")
SHA = re.compile(r"[0-9a-fA-F]{40}\Z")
REVIEW_STATES = ("APPROVED", "COMMENTED", "CHANGES_REQUESTED", "DISMISSED", "approved", "needs-changes", "incomplete")
ATTEMPT_OUTCOMES = ("succeeded", "failed", "skipped", "unknown")


def project(evidence, workflow_failures, scope_verified, route_valid, source_complete, has_privacy_leak):
    """Keep stable platform references and attested scope, without review text or paths."""
    def safe_text(value, limit=256):
        return value if (isinstance(value, str) and len(value) <= limit and value.isprintable()
                         and not has_privacy_leak(value)) else None

    rows = []
    for key, source in (("evidence", None), ("dismissedReviews", "dismissed"),
                        ("failures", "failure"), ("invalid", "invalid")):
        for item in evidence.get(key, []):
            origin = source or item["source"]
            if origin == "comment" and not route_valid(item):
                # The parser already emitted this occurrence in `invalid`. Retain one unknown
                # event, not an assessment and a competing invalid event for the same comment.
                continue
            actor = item.get("actor")
            if not isinstance(actor, str) or not REVIEWER.fullmatch(actor) or has_privacy_leak(actor):
                actor = "unknown"
            route = item.get("route") or {}
            scope = scope_verified(item) if origin == "comment" else False
            rows.append({
                "source": origin,
                "id": _positive_id(item.get("id")), "actor": actor.lower(),
                "head": _sha(item.get("head")), "base": safe_text(item.get("base")),
                "baseSha": _sha(item.get("baseSha")), "submitted": safe_text(item.get("submitted"), 64),
                "state": _choice(item.get("state"), REVIEW_STATES),
                "coverage": _choice(item.get("coverage"), ("COMPLETE", "INCOMPLETE")),
                "kind": _choice(item.get("kind"), ("trust-boundary",)),
                "failure_category": safe_text(item.get("kind"), 40) if origin == "failure" else None,
                **({"edit_status_unavailable": True} if origin == "invalid"
                    and item.get("reason") == "comment_edit_status_unavailable" and not item.get("editedAt") else {}),
                "advisory": item.get("advisory") if type(item.get("advisory")) is bool else None,
                "benchmark": item.get("benchmark") if type(item.get("benchmark")) is bool else None,
                "round": item.get("round") if type(item.get("round")) is int else None,
                "mode": _choice(item.get("mode"), ("full", "delta", "base-sync")),
                "attestation_digest": _attestation_digest(item),
                "scope_verified": scope is True,
                **({"scope_lookup_unavailable": True} if scope is None else {}),
                "route": _project_route(route),
                "model_cohort": (safe_text(_model_name(route.get("succeeded")), 100)
                                 if route.get("status") == "present" else "unknown"),
            })
    for failure in workflow_failures:
        rows.append({
            "source": "failure", "actor": "custom", "id": _positive_id(failure["id"]),
            "head": _sha(failure["head"]), "base": safe_text(failure["base"]),
            "baseSha": _sha(failure["baseSha"]), "submitted": safe_text(failure["submitted"], 64),
            "failure_category": safe_text(failure["category"], 40),
        })
    return {"version": VERSION, "source_complete": source_complete, "rows": sorted(rows, key=_row_order)}


def rows_from(projection):
    """Return supported rows or None for absent, malformed, or future projections."""
    if not isinstance(projection, dict) or type(projection.get("version")) is not int or projection["version"] != VERSION:
        return None
    rows = projection.get("rows")
    if not isinstance(rows, list) or not all(
        isinstance(row, dict) and isinstance(row.get("source"), str) and row["source"] in SOURCES
        and isinstance(row.get("actor"), str) and REVIEWER.fullmatch(row["actor"])
        and (row.get("id") is None or _positive_id(row["id"]) is not None)
        for row in rows
    ):
        return None
    return rows


def production_rows(rows):
    """Omit known advisory/benchmark events, retaining inconsistent copies as unresolved."""
    shapes = _signatures(rows)
    quarantined = {_source_id(row) for row in rows
                   if row.get("retained_conflict") is True and _positive_id(row.get("id")) is not None}
    result = []
    for row in rows:
        identity = _source_id(row)
        if row.get("retained_conflict") is True or identity in quarantined or len(shapes.get(identity, ())) > 1:
            result.append(dict(row, retained_conflict=True, scope_verified=False, benchmark=False, advisory=False))
        elif row.get("advisory") is not True and row.get("benchmark") is not True:
            result.append(row)
    return result


def retain_history(previous, fresh):
    """Keep missing or contradictory observations unresolved across snapshots."""
    old_rows, new_rows = rows_from(previous), rows_from(fresh)
    if old_rows is None or new_rows is None:
        return
    prior_signatures = _signatures(old_rows)
    fresh_signatures = _signatures(new_rows)
    fresh_by_id = defaultdict(list)
    for row in new_rows:
        if _positive_id(row.get("id")) is not None:
            fresh_by_id[_source_id(row)].append(row)
    existing = {_signature(row, include_observation_status=True) for row in new_rows}

    def retain(candidate):
        signature = _signature(candidate, include_observation_status=True)
        if signature not in existing:
            existing.add(signature)
            new_rows.append(candidate)

    for row in old_rows:
        identity = _source_id(row)
        old = prior_signatures.get(identity, set())
        fresh_shapes = fresh_signatures.get(identity, set())
        fresh_copies = fresh_by_id.get(identity, ())
        if row.get("retained_conflict") is True or len(old) > 1:
            retain(dict(row, retained_conflict=True, scope_verified=False))
        elif not fresh_copies:
            retain(dict(row, missing_on_read=True, scope_verified=False))
        elif old != fresh_shapes and not _superseded(row, fresh_copies, fresh_shapes):
            retain(dict(row, retained_conflict=True, scope_verified=False))
        elif (len(old) == 1 and old == fresh_shapes and previous.get("source_complete") is True
              and row.get("scope_verified") is True and row.get("attestation_digest")
              and all(copy.get("scope_lookup_unavailable") is True and not copy.get("retained_conflict")
                      and not copy.get("missing_on_read") for copy in fresh_copies)):
            # The same unedited attestation and immutable revision still have their prior verified scope.
            for copy in fresh_copies:
                copy["scope_verified"] = True
    new_rows.sort(key=_row_order)


def _superseded(prior, fresh, shapes):
    """Only a platform dismissal, invalidation, or verified re-read supersedes an earlier row."""
    if len(shapes) != 1:
        return False
    current = fresh[0]
    if prior.get("submitted") is None or any(prior.get(key) != current.get(key) for key in ("actor", "submitted")):
        return False
    transition = prior["source"], current["source"]
    if transition == ("review", "dismissed"):
        return True
    if transition == ("comment", "invalid"):
        # A newly non-production classification must not erase a possibly production assessment.
        return all(current.get(lane) is None or current[lane] == (prior.get(lane) is True)
                   for lane in ("advisory", "benchmark"))
    # A parsed comment has independently verified edit status. Scope can still be unknown.
    return (prior["source"] == "invalid" and prior.get("edit_status_unavailable") is True
            and current["source"] == "comment")


def platform_source(row):
    source = row["source"]
    if source == "failure":
        return "comment" if row["actor"] == "custom" else "review"
    return {"dismissed": "review", "invalid": "comment"}.get(source, source)


def _source_id(row):
    return platform_source(row), row.get("id")


def _positive_id(value):
    return value if type(value) is int and value > 0 else None


def _choice(value, choices, default=None):
    return value if isinstance(value, str) and value in choices else default


def _sha(value):
    return value.lower() if isinstance(value, str) and SHA.fullmatch(value) else None


def _attestation_digest(row):
    paths = row.get("reviewedPaths")
    if row.get("reviewedPathsSource") != "reviewer_inspection_attestation_v1" or not isinstance(paths, list):
        return None
    if not all(isinstance(path, str) and bool(path) for path in paths):
        return None
    # Keep agreement about the claimed paths, separately from a transient comparison lookup.
    canonical = json.dumps(sorted(paths), separators=(",", ":")).encode("ascii")
    return hashlib.sha256(canonical).hexdigest()


def _project_route(route):
    if route.get("status") != "present":
        return None
    fallback = route.get("fallback")
    return {"status": "present", "fallback": fallback if type(fallback) is bool else None,
            "attempts": [{"outcome": _choice(attempt.get("outcome"), ATTEMPT_OUTCOMES, "unknown")}
                         for attempt in route.get("attempts", [])]}


def _signatures(rows):
    signatures = defaultdict(set)
    for row in rows:
        if _positive_id(row.get("id")) is not None and row.get("retained_conflict") is not True:
            signatures[_source_id(row)].add(_signature(row))
    return signatures


def _signature(row, *, include_observation_status=False):
    value = row if include_observation_status else {key: value for key, value in row.items()
                                                    if key not in ("scope_verified", "scope_lookup_unavailable",
                                                                   "missing_on_read")}
    return json.dumps(value, sort_keys=True)


def _row_order(row):
    return row.get("submitted") or "", row["source"], row.get("id") or 0, _signature(row, include_observation_status=True)


def _model_name(model):
    if not isinstance(model, dict):
        return "unknown"
    provider, name, effort = (model.get(key) for key in ("provider", "model", "effort"))
    if not all(isinstance(value, str) and value != "unknown" for value in (provider, name, effort)):
        return "unknown"
    label = f"{provider}/{name}#{effort}"
    return label if MODEL_COHORT.fullmatch(label) else "unknown"
