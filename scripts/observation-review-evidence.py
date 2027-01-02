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
LANES = ("advisory", "benchmark")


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


def rows_at(projection, cutoff, *, inclusive=False):
    """Use a saved unedited observation only for a horizon it actually covers."""
    rows = rows_from(projection)
    if rows is None:
        return None
    signatures, quarantined = _signatures(rows), _quarantined_ids(rows)
    result = []
    for row in rows:
        saved = _saved_scope(row)
        identity = _source_id(row)
        if saved is not None and len(signatures.get(identity, ())) == 1 and identity not in quarantined:
            through = _timestamp(row["scope_history"].get("verified_unedited_through"))
            submitted = _timestamp(row.get("submitted"))
            edited = _timestamp(row.get("edited_at"))
            edit_outside = row.get("edited_at") is None or (
                edited is not None and through is not None and edited >= through
                and (edited > cutoff or not inclusive and edited == cutoff)
            )
            if through is not None and submitted is not None and submitted <= through and cutoff <= through and edit_outside:
                row = saved
        result.append(row)
    return result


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


def retain_history(previous, fresh, *, previous_at=None, recovering=False):
    """Keep missing or contradictory observations unresolved across snapshots."""
    old_rows, new_rows = rows_from(previous), rows_from(fresh)
    if old_rows is None or new_rows is None:
        return
    previous_complete = previous.get("source_complete") is True
    fresh_complete = fresh.get("source_complete") is True
    prior_signatures = _signatures(old_rows)
    fresh_signatures = _signatures(new_rows)
    quarantined = _quarantined_ids(old_rows + new_rows)
    fresh_by_id = defaultdict(list)
    for row in new_rows:
        if _positive_id(row.get("id")) is not None:
            fresh_by_id[_source_id(row)].append(row)
    existing = {_signature(row, include_observation_status=True) for row in new_rows}

    def retain(candidate):
        if recovering:
            candidate.pop("scope_history", None)
        signature = _signature(candidate, include_observation_status=True)
        if signature not in existing:
            existing.add(signature)
            new_rows.append(candidate)

    for row in old_rows:
        identity = _source_id(row)
        old = prior_signatures.get(identity, set())
        fresh_shapes = fresh_signatures.get(identity, set())
        fresh_copies = fresh_by_id.get(identity, ())
        # A ledger repair can replay captures out of order. Require a fresh comparison there.
        prior_scope = (not recovering and identity not in quarantined and row["source"] == "comment"
                       and row.get("attestation_digest")
                       and (row.get("scope_verified_before_gap") is True
                            or previous_complete and row.get("scope_verified") is True))
        history = None
        if not recovering and previous_at is not None and len(old) == 1 and identity not in quarantined:
            history = row.get("scope_history")
            if prior_scope and previous_complete and row.get("scope_verified") is True and not row.get("missing_on_read"):
                saved = dict(row)
                saved.pop("scope_history", None)
                history = {"verified_unedited_through": previous_at.isoformat(), "row": saved}
        if identity in quarantined or len(old) > 1:
            retain(dict(row, retained_conflict=True, scope_verified=False))
        elif not fresh_copies:
            missing = dict(row, missing_on_read=True, scope_verified=False)
            missing.pop("scope_history", None)
            if prior_scope and not fresh_complete:
                missing["scope_verified_before_gap"] = True
            else:
                missing.pop("scope_verified_before_gap", None)
            if history is not None:
                missing["scope_history"] = history
            retain(missing)
        elif old != fresh_shapes and not _superseded(row, fresh_copies, fresh_shapes):
            retain(dict(row, retained_conflict=True, scope_verified=False))
        else:
            claim_digest = _verified_claim_digest(row)
            if (claim_digest is not None
                    and fresh_copies[0].get("edit_status_unavailable") is True
                    and _same_publication(row, fresh_copies[0])):
                # Identity is still useful during repair. Replay cannot supply current lane or scope credit.
                verified_lane = not recovering and _matches_verified_lane(row, fresh_copies[0])
                for copy in fresh_copies:
                    copy["verified_claim_digest"] = claim_digest
                    if verified_lane:
                        copy.update({lane: row.get(lane) for lane in LANES})
            if (len(old) == 1 and old == fresh_shapes and prior_scope
                    and all(copy.get("scope_lookup_unavailable") is True or copy.get("scope_verified") is True
                            for copy in fresh_copies)):
                for copy in fresh_copies:
                    copy["scope_verified"] = fresh_complete
                    if not fresh_complete:
                        # Preserve the earlier complete read as evidence, without scoring the gap.
                        copy["scope_verified_before_gap"] = True
            _carry_scope_history(row, fresh_copies, history)
    new_rows.sort(key=_row_order)


def _carry_scope_history(prior, copies, history):
    edited = any(row.get("edited_comment") is True for row in (prior, *copies))
    first_edit = min((at for row in (prior, *copies) if (at := _timestamp(row.get("edited_at"))) is not None),
                     default=None)
    for copy in copies:
        if copy["source"] == "invalid" and (edited or copy.get("edit_status_unavailable") is True):
            if edited:
                copy["edited_comment"] = True
                copy.pop("edit_status_unavailable", None)
                copy.pop("claim_digest", None)
                copy.pop("verified_claim_digest", None)
            if first_edit is not None:
                copy["edited_at"] = first_edit.isoformat()
            if history is not None:
                copy["scope_history"] = history
        elif (copy["source"] == "comment" and isinstance(history, dict)
              and (copy.get("scope_lookup_unavailable") is True or copy.get("scope_verified_before_gap") is True)):
            saved = history.get("row")
            if isinstance(saved, dict) and _signature(saved) == _signature(copy):
                copy["scope_history"] = history


def _saved_scope(row):
    history = row.get("scope_history")
    saved = history.get("row") if isinstance(history, dict) else None
    invalidated = row["source"] == "invalid" and (row.get("edited_comment") or row.get("edit_status_unavailable"))
    if (isinstance(saved, dict) and saved.get("source") == "comment" and saved.get("scope_verified") is True
            and saved.get("attestation_digest") and saved.get("id") == row.get("id")
            and _same_publication(saved, row)
            and (invalidated or _signature(row) == _signature(saved))):
        return saved
    return None


def _same_publication(prior, current):
    return prior.get("submitted") is not None and all(prior.get(key) == current.get(key) for key in ("actor", "submitted"))


def _verified_claim_digest(row):
    if row.get("edited_comment") is True:
        return None
    if row.get("edit_status_unavailable") is not True or any(row.get(lane) is True for lane in LANES):
        digest = row.get("claim_digest")
    elif row.get("verified_claim_digest") is not None:
        digest = row["verified_claim_digest"]
    else:
        # A previous projection can already have retained the earlier scoped row through a gap.
        saved = _saved_scope(row)
        digest = saved.get("claim_digest") if saved is not None else None
    return digest if isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest) else None


def _matches_verified_lane(prior, current):
    verified = _verified_claim_digest(prior)
    return (prior["source"] in ("comment", "invalid") and not prior.get("edited_comment")
            and current.get("edit_status_unavailable") is True and any(prior.get(lane) is True for lane in LANES)
            and verified is not None and current.get("claim_digest") == verified)


def _superseded(prior, fresh, shapes):
    """Only a platform dismissal, invalidation, or verified re-read supersedes an earlier row."""
    if len(shapes) != 1:
        return False
    current = fresh[0]
    if not _same_publication(prior, current):
        return False
    transition = prior["source"], current["source"]
    verified, claimed = _verified_claim_digest(prior), current.get("claim_digest")
    if verified is not None and claimed is not None and verified != claimed:
        return False
    if transition == ("review", "dismissed"):
        return True
    if transition == ("comment", "invalid"):
        if (verified is not None and claimed is None and not current.get("edited_comment")
                and not current.get("edit_status_unavailable")):
            return False
        # A newly non-production classification must not erase a possibly production assessment.
        return all(current.get(lane) is None or current[lane] == (prior.get(lane) is True) for lane in LANES)
    if transition == ("invalid", "invalid") and _matches_verified_lane(prior, current):
        return True
    if (transition == ("invalid", "invalid") and verified is not None
            and prior.get("edit_status_unavailable") is True and current.get("edit_status_unavailable") is True
            and (claimed is None or prior.get("claim_digest") is None)
            and all(current.get(lane) is None for lane in LANES)):
        return True  # A missing marker cannot replace the verified claim remembered for the gap.
    if transition == ("invalid", "invalid") and any(row.get("edited_comment") is True for row in (prior, current)):
        temporary = ("edit_status_unavailable", "claim_digest")
        return _signature({key: value for key, value in prior.items() if key not in temporary}) == _signature(
            {key: value for key, value in current.items() if key not in temporary})
    if transition in (("comment", "comment"), ("invalid", "invalid")):
        # A pre-fingerprint projection must be refreshed, not mistaken for a conflicting route.
        added = {key for key in ("route_identity_digest", "claim_digest") if key not in prior}
        return _signature(prior) == _signature({key: value for key, value in current.items()
                                                if key not in added})
    # A parsed comment has independently verified edit status. Scope can still be unknown.
    return (prior["source"] == "invalid" and prior.get("edit_status_unavailable") is True
            and current["source"] == "comment"
            and all(prior.get(lane) is None or prior[lane] == current.get(lane) for lane in LANES))


def platform_source(row):
    source = row["source"]
    if source == "failure":
        return "comment" if row["actor"] == "custom" else "review"
    return {"dismissed": "review", "invalid": "comment"}.get(source, source)


def _source_id(row):
    return platform_source(row), row.get("id")


def _quarantined_ids(rows):
    quarantined = set()
    claims = defaultdict(set)
    for row in rows:
        if _positive_id(row.get("id")) is None:
            continue
        identity = _source_id(row)
        if row.get("retained_conflict") is True:
            quarantined.add(identity)
        verified = _verified_claim_digest(row)
        if verified is not None:
            claims[identity].add(verified)
    # Replayed gaps can have identical row shapes but remember different verified claims.
    return quarantined | {identity for identity, verified in claims.items() if len(verified) > 1}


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
                                                                   "scope_verified_before_gap", "missing_on_read",
                                                                   "scope_history", "edited_comment", "edited_at",
                                                                   "lane_claim", "verified_claim_digest")}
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
