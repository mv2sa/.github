"""Sanitized review evidence for the prospective delivery ledger."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
import hashlib
import json
import re


VERSION = 1
REVIEWER = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,72}(?:\[bot\])?\Z")
SOURCES = frozenset({"review", "comment", "dismissed", "failure", "invalid"})
MODEL_COHORT = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_./:+@#-]{0,99}\Z")
SHA = re.compile(r"[0-9a-fA-F]{40}\Z")
CLAIM_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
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
            edited = _timestamp(item.get("verifiedEditAt")) if origin == "invalid" else None
            claim = item.get("claimDigest")
            rows.append({
                "source": origin,
                "id": _positive_id(item.get("id")), "actor": actor.lower(),
                "head": _sha(item.get("head")), "base": safe_text(item.get("base")),
                "baseSha": _sha(item.get("baseSha")), "submitted": safe_text(item.get("submitted"), 64),
                "state": _choice(item.get("state"), REVIEW_STATES),
                "coverage": _choice(item.get("coverage"), ("COMPLETE", "INCOMPLETE")),
                "kind": _choice(item.get("kind"), ("trust-boundary",)),
                "failure_category": safe_text(item.get("kind"), 40) if origin == "failure" else None,
                **({"edited_comment": True} if origin == "invalid"
                    and item.get("reason") == "edited_publisher_comment" else {}),
                **({"edited_at": edited.isoformat()} if edited is not None else {}),
                **({"edit_status_unavailable": True} if origin == "invalid"
                    and item.get("reason") == "comment_edit_status_unavailable" and not item.get("editedAt") else {}),
                **({"claim_digest": claim} if isinstance(claim, str) and CLAIM_DIGEST.fullmatch(claim) else {}),
                "advisory": item.get("advisory") if type(item.get("advisory")) is bool else None,
                "benchmark": item.get("benchmark") if type(item.get("benchmark")) is bool else None,
                "round": item.get("round") if type(item.get("round")) is int else None,
                "mode": _choice(item.get("mode"), ("full", "delta", "base-sync")),
                "attestation_digest": _attestation_digest(item),
                "scope_verified": scope is True,
                **({"scope_lookup_unavailable": True} if scope is None else {}),
                "route": _project_route(route),
                **({"route_identity_digest": _route_identity_digest(route)}
                   if route.get("status") == "present" else {}),
                "model_cohort": (safe_text(_model_name(route.get("succeeded")), 100)
                                 if route.get("status") == "present" else "unknown"),
            })
    for failure in workflow_failures:
        claim = failure.get("claimDigest")
        rows.append({
            "source": "failure", "actor": "custom", "id": _positive_id(failure["id"]),
            "head": _sha(failure["head"]), "base": safe_text(failure["base"]),
            "baseSha": _sha(failure["baseSha"]), "submitted": safe_text(failure["submitted"], 64),
            "failure_category": safe_text(failure["category"], 40),
            **({"claim_digest": claim} if isinstance(claim, str) and CLAIM_DIGEST.fullmatch(claim) else {}),
            **({"benchmark": True} if failure.get("benchmark") is True else {}),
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
    quarantined = _quarantined_ids(rows)
    result = []
    for row in rows:
        identity = _source_id(row)
        if row.get("retained_conflict") is True or identity in quarantined or len(shapes.get(identity, ())) > 1:
            result.append(dict(row, retained_conflict=True, scope_verified=False, benchmark=False, advisory=False))
        elif row.get("advisory") is not True and row.get("benchmark") is not True:
            result.append(row)
    return result


def platform_source(row):
    source = row["source"]
    if source == "failure":
        return "comment" if row["actor"] == "custom" else "review"
    return {"dismissed": "review", "invalid": "comment"}.get(source, source)


def _source_id(row):
    return platform_source(row), row.get("id")


def _quarantined_ids(rows):
    return {_source_id(row) for row in rows
            if row.get("retained_conflict") is True and _positive_id(row.get("id")) is not None}


def _positive_id(value):
    return value if type(value) is int and value > 0 else None


def _choice(value, choices, default=None):
    return value if isinstance(value, str) and value in choices else default


def _sha(value):
    return value.lower() if isinstance(value, str) and SHA.fullmatch(value) else None


def _timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _attestation_digest(row):
    paths = row.get("reviewedPaths")
    if row.get("reviewedPathsSource") != "reviewer_inspection_attestation_v1" or not isinstance(paths, list):
        return None
    if not all(isinstance(path, str) and bool(path) for path in paths):
        return None
    # Keep agreement about the claimed paths, separately from a transient comparison lookup.
    return _digest(sorted(paths))


def _digest(value):
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(canonical).hexdigest()


def _route_identity_digest(route):
    def identity(model):
        # Compare normalized identities before sanitizing display labels. Only the digest is stored.
        return tuple(model[key] for key in ("provider", "model", "effort"))

    return _digest({
        "configured": [identity(model) for model in route.get("configured", [])],
        "attempted": [identity(attempt) for attempt in route.get("attempts", [])],
        "succeeded": identity(route["succeeded"]) if isinstance(route.get("succeeded"), dict) else None,
    })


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
                                                                   "edited_comment", "edited_at")}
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
