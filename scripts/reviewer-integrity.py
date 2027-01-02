"""Read-only reconciliation of reviewer assignment, execution, revisions and scope.

The collector reuses review-evidence.py and adds only GitHub timeline, inline-comment,
changed-file and check-run evidence. Missing policy or scope evidence stays unknown.
"""
import argparse
import hashlib
import json
import re
import subprocess
import runpy
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path


REV = runpy.run_path(str(Path(__file__).resolve().parent / "review-evidence.py"))
BOT_ALIASES = {
    "copilot": "copilot",
    "copilot-pull-request-reviewer[bot]": "copilot",
    "coderabbitai[bot]": "coderabbit",
    "heydeer[bot]": "heydeer",
    "sourcery-ai[bot]": "sourcery",
    "codeant-ai[bot]": "codeant",
}
LABEL_REVIEWERS = {
    "copilot": "copilot",
    "custom": "custom",
    "coderabbit": "coderabbit",
    "heydeer": "heydeer",
    "sourcery": "sourcery",
    "codeant": "codeant",
}
ASSIGNMENT_RE = re.compile(r"^<!-- mv2sa-assignment:(\d+):(\d+):v1:([a-z0-9-]+) -->")
DISPATCH_RE = re.compile(r"^<!-- mv2sa-dispatch:(\d+):(\d+):v1:([a-z0-9-]+):([0-9a-f]{64}) -->")
META_RE = re.compile(r"<!-- pr-review-(meta|advisory) (\{[^\n]*\}) -->\s*$")
WORKFLOW_PROGRESS_RE = re.compile(r"<!-- pr-review-progress (\{[^{}\n]*\}) -->\s*$")
WORKFLOW_ATTEMPT_RE = re.compile(r"<!-- pr-review-attempt (\{[^{}\n]*\}) -->\s*$")
QUOTA_RE = re.compile(r"(?:quota|free[\s_-]*limit|billing[\s_-]*limit)", re.I)
RATE_LIMIT_RE = re.compile(r"rate[\s_-]*limit", re.I)
HTTP_429_RE = re.compile(r"(?:http[\s_-]*429|\b429\b)", re.I)
SAFE_FAILURE_CATEGORIES = {
    "quota", "rate-limit", "http-429", "auth", "model-route", "model-not-found",
    "context-limit", "timeout", "provider-timeout", "transport", "provider-internal",
    "invalid-request", "invalid-output", "unsupported-operation", "content-filter",
    "malformed-output", "aborted", "unknown", "failure", "check_failure",
    "runner-timeout", "launch", "killed",
}
COMPARE_FILE_LIMIT = 300
WORKFLOW_PROGRESS_MAX_AGE_SECONDS = 22 * 60
GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$", re.I)


def _json(path):
    return json.loads(subprocess.check_output(["gh", "api", path], text=True, stderr=subprocess.DEVNULL))


def _pages(path, key=None):
    raw = subprocess.check_output(
        ["gh", "api", "--paginate", "--slurp", path],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    try:
        pages = json.loads(raw)
    except (TypeError, ValueError, RecursionError) as error:
        raise ValueError("GitHub pagination response is invalid") from error
    if not isinstance(pages, list):
        raise ValueError("GitHub pagination response is not a list")
    if not pages:
        raise ValueError("GitHub pagination response contains no page")
    result = []
    for page in pages:
        if key is None:
            if not isinstance(page, list):
                raise ValueError("GitHub pagination page is not a list")
            if any(not isinstance(item, dict) for item in page):
                raise ValueError("GitHub pagination page contains a malformed item")
            result.extend(page)
        else:
            if not isinstance(page, dict) or not isinstance(page.get(key), list):
                raise ValueError(f"GitHub pagination page is missing {key}")
            if any(not isinstance(item, dict) for item in page[key]):
                raise ValueError(f"GitHub pagination page contains a malformed {key} item")
            result.extend(page[key])
    return result


def _reviewer(value, review_bot=None):
    if isinstance(value, dict):
        value = value.get("login")
    if not isinstance(value, str) or not value:
        return None
    login = value.lower()
    if login in BOT_ALIASES:
        return BOT_ALIASES[login]
    if login == "github-actions[bot]":
        return f"bot:{login}"
    if review_bot and login == review_bot.lower():
        return "custom"
    if login.endswith("[bot]") or login.endswith("-bot"):
        return f"bot:{login}"
    return f"user:{login}"


def _event_key(event):
    if event.get("id") is not None:
        return ("id", str(event["id"]))
    actor = event.get("actor") if isinstance(event.get("actor"), dict) else {}
    requested = event.get("requested_reviewer") if isinstance(event.get("requested_reviewer"), dict) else {}
    label = event.get("label") if isinstance(event.get("label"), dict) else {}
    return (
        "fallback",
        event.get("event"),
        event.get("created_at"),
        actor.get("login"),
        requested.get("login"),
        label.get("name"),
    )


def _dedupe(rows, key_fn):
    seen, unique, duplicates = set(), [], 0
    for row in rows or []:
        key = key_fn(row)
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        unique.append(row)
    return unique, duplicates


def _dedupe_checks(rows):
    unique = {}
    unbound = []
    duplicates = 0
    conflicts = set()
    for row in rows or []:
        if not isinstance(row, dict):
            unbound.append(dict(attributionReason="malformed_check_run"))
            continue
        check_id = row.get("id")
        key = (
            ("id", str(check_id))
            if check_id is not None
            else ("row", row.get("reviewer"), row.get("head"), row.get("name"),
                  row.get("status"), row.get("conclusion"), row.get("startedAt"))
        )
        if not row.get("reviewer"):
            unbound.append(row)
            continue
        if key in conflicts:
            unbound.append(row)
            continue
        previous = unique.get(key)
        if previous is None:
            unique[key] = row
        elif (
            previous.get("reviewer") == row.get("reviewer")
            and previous.get("head") == row.get("head")
        ):
            duplicates += 1
        else:
            unique.pop(key, None)
            conflicts.add(key)
            unbound.extend((
                dict(previous, reviewer=None, attributionReason="conflicting_check_identity"),
                dict(row, reviewer=None, attributionReason="conflicting_check_identity"),
            ))
            duplicates += 1
    return list(unique.values()), duplicates, unbound


def _timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except ValueError:
        return None


def _row_key(row):
    if row.get("id") is not None:
        return (row.get("source"), str(row["id"]))
    return (
        row.get("source"),
        row.get("reviewer"),
        row.get("head"),
        row.get("submitted"),
        row.get("state"),
        row.get("round"),
        row.get("mode"),
    )


def _annotation_key(row):
    if row.get("source") == "check":
        return (
            "check",
            row.get("checkRunId"),
            str(row.get("id")) if row.get("id") is not None else None,
            row.get("reviewer"),
            row.get("head"),
            row.get("path"),
            row.get("line"),
            row.get("startColumn"),
            row.get("endLine"),
            row.get("endColumn"),
            row.get("title"),
            row.get("annotationLevel"),
            row.get("body"),
        )
    return str(row.get("id")) if row.get("id") is not None else (
        row.get("reviewId"), row.get("reviewer"), row.get("head"),
        row.get("path"), row.get("line"), row.get("body"),
    )


def _annotation_fingerprint(row):
    body = re.sub(r"\s+", " ", str(row.get("body") or row.get("message") or "")).strip()
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    line = row.get("line") or row.get("original_line")
    end_line = row.get("endLine") or row.get("end_line") or line
    return (
        row.get("reviewer"),
        row.get("head"),
        row.get("path"),
        line,
        row.get("startColumn"),
        end_line,
        row.get("endColumn"),
        digest,
    )


def _comment_meta(comment):
    if not isinstance(comment, dict) or not isinstance(comment.get("body"), str):
        return None
    body = comment["body"].replace("\r\n", "\n")
    match = META_RE.search(body)
    if not match:
        return None
    try:
        meta = json.loads(match[2])
    except (ValueError, TypeError, RecursionError):
        return None
    return (match[1], meta) if isinstance(meta, dict) else None


def _valid_report_metadata(meta):
    if not isinstance(meta, dict):
        return False
    verdict = meta.get("verdict")
    mode = meta.get("mode")
    round_number = meta.get("round")
    coverage = meta.get("coverage")
    reviewed_paths = meta.get("reviewedPaths")
    reviewed_paths_status = meta.get("reviewedPathsStatus")
    reviewed_paths_source = meta.get("reviewedPathsSource")
    return (
        isinstance(meta.get("head"), str) and bool(meta["head"])
        and verdict in ("approved", "needs-changes", "incomplete")
        and (meta.get("base") is None or isinstance(meta.get("base"), str)
             and bool(meta["base"]))
        and (meta.get("baseSha") is None or isinstance(meta.get("baseSha"), str)
             and bool(meta["baseSha"]))
        and (mode is None or mode in ("full", "delta", "base-sync"))
        and (
            round_number is None
            or isinstance(round_number, int)
            and not isinstance(round_number, bool)
            and round_number > 0
        )
        and (
            coverage is None
            or isinstance(coverage, str) and coverage.upper() in ("COMPLETE", "INCOMPLETE")
        )
        and (
            reviewed_paths_status is None
            or reviewed_paths_status in (
                "unknown_size_limit",
                "unknown_inspection_attestation",
            )
            and reviewed_paths is None
        )
        and (
            reviewed_paths_source is None
            or reviewed_paths_source == "reviewer_inspection_attestation_v1"
            and isinstance(reviewed_paths, list)
        )
        and (
            reviewed_paths is None
            or isinstance(reviewed_paths, list)
            and all(isinstance(path, str) and bool(path) for path in reviewed_paths)
            and len(reviewed_paths) == len(set(reviewed_paths))
        )
    )


def _valid_report_row(row):
    if not isinstance(row, dict) or row.get("source") != "comment":
        return False
    metadata = dict(
        head=row.get("head"),
        verdict=row.get("state"),
        mode=row.get("mode"),
        base=row.get("base"),
        baseSha=row.get("baseSha"),
        round=row.get("round"),
        coverage=row.get("coverage"),
        reviewedPaths=row.get("reviewedPaths"),
        reviewedPathsSource=row.get("reviewedPathsSource"),
        reviewedPathsStatus=row.get("reviewedPathsStatus"),
    )
    return (
        _valid_report_metadata(metadata)
        and isinstance(row.get("actor"), str)
        and (row.get("submitted") is None or isinstance(row.get("submitted"), str))
        and (row.get("advisory") is None or isinstance(row.get("advisory"), bool))
        and (row.get("benchmark") is None or isinstance(row.get("benchmark"), bool))
        and (row.get("kind") is None or isinstance(row.get("kind"), str))
        and (row.get("model") is None or isinstance(row.get("model"), str))
        and (row.get("provenance") is None or isinstance(row.get("provenance"), str))
        and (row.get("trigger") is None or isinstance(row.get("trigger"), str))
        and (row.get("coverage") is None or row.get("coverage") in ("COMPLETE", "INCOMPLETE"))
        and (
            row.get("reviewedPathsStatus") is None
            or row.get("reviewedPathsStatus") in (
                "unknown_size_limit",
                "unknown_inspection_attestation",
            )
            and row.get("reviewedPaths") is None
        )
        and (
            row.get("reviewedPathsSource") is None
            or row.get("reviewedPathsSource") == "reviewer_inspection_attestation_v1"
            and isinstance(row.get("reviewedPaths"), list)
        )
        and (
            row.get("reviewedPaths") is None
            or isinstance(row.get("reviewedPaths"), list)
            and all(isinstance(path, str) and bool(path) for path in row["reviewedPaths"])
            and len(row["reviewedPaths"]) == len(set(row["reviewedPaths"]))
        )
    )


def _trusted_report_comment(comment, review_bot):
    if not isinstance(comment, dict):
        return False
    trusted_login = REV["_trusted_review_bot"](review_bot)
    user = comment.get("user") if isinstance(comment.get("user"), dict) else {}
    login = user.get("login")
    return (
        trusted_login is not None
        and isinstance(login, str)
        and login.lower() == trusted_login.lower()
        and REV["_comment_is_unedited"](comment)
    )


def _annotate_comment_edit_statuses(comments, *status_maps):
    for comment in comments or []:
        if not isinstance(comment, dict):
            continue
        node_id = comment.get("node_id")
        key = node_id if isinstance(node_id, str) and node_id else None
        known = bool(status_maps) and key is not None
        values = []
        for statuses in status_maps:
            if not isinstance(statuses, dict) or key not in statuses:
                known = False
                continue
            value = statuses[key]
            if value is not None and not isinstance(value, str):
                known = False
            values.append(value)
        if len(values) != len(status_maps) or values and any(
            value != values[0] for value in values[1:]
        ):
            known = False
        comment["_commentEditStatusKnown"] = known
        comment["_commentLastEditedAt"] = values[0] if known and values else None


def _comment_report_revision_observations(comments, review_bot=None):
    observations = []
    for comment in comments or []:
        if not isinstance(comment, dict):
            continue
        body = comment.get("body")
        if (
            not _trusted_report_comment(comment, review_bot)
            or not isinstance(body, str)
            or not body.replace("\r\n", "\n").startswith("<h3>Code Review Summary</h3>")
        ):
            continue
        body = body.replace("\r\n", "\n")
        parsed = _comment_meta(comment)
        if not parsed:
            continue
        _, meta = parsed
        metadata_revision = (
            meta.get("head"), meta.get("baseSha"), meta.get("base")
        )
        if all(isinstance(value, str) and value for value in metadata_revision):
            observations.append(metadata_revision)
        route = _platform_comment_route(comment, meta)
        binding = route.get("revisionBinding")
        if isinstance(binding, dict):
            route_revision = (
                binding.get("headSha"),
                binding.get("baseSha"),
                binding.get("baseRef"),
            )
            if all(isinstance(value, str) and value for value in route_revision):
                observations.append(route_revision)
    return observations


def _platform_comment_route(comment, meta):
    return REV["route"](_platform_comment_provenance(comment), meta)


def _platform_comment_provenance(comment):
    body = comment.get("body")
    if not isinstance(body, str):
        return ""
    return REV["_comment_provenance"](body.replace("\r\n", "\n"))


def _report_route_matches_comment(row, platform_route):
    if "route" not in row:
        return (
            row.get("provenance") in (None, "absent")
            and platform_route.get("status") == "absent"
        )
    return row.get("route") == platform_route


def _report_signature(row):
    return (
        row.get("source"),
        str(row.get("id")) if row.get("id") is not None else None,
        row.get("actor"),
        row.get("head"),
        row.get("submitted"),
        row.get("state"),
        row.get("mode"),
        row.get("base"),
        row.get("baseSha"),
        row.get("round"),
        row.get("coverage"),
        row.get("kind"),
        tuple(row.get("reviewedPaths") or []),
        row.get("reviewedPathsSource"),
        row.get("reviewedPathsStatus"),
        row.get("advisory"),
        row.get("benchmark"),
        row.get("provenance"),
        row.get("model"),
        row.get("trigger"),
        json.dumps(row.get("route"), sort_keys=True, separators=(",", ":")),
    )


def _platform_comment_signature(comment):
    user = comment.get("user") if isinstance(comment.get("user"), dict) else {}
    return (
        str(comment.get("id")) if comment.get("id") is not None else None,
        user.get("id"),
        user.get("login"),
        user.get("type"),
        comment.get("created_at"),
        comment.get("updated_at"),
        comment.get("body"),
    )


def _platform_review_signature(review):
    user = review.get("user") if isinstance(review.get("user"), dict) else {}
    return (
        str(review.get("id")) if review.get("id") is not None else None,
        user.get("id"),
        user.get("login"),
        user.get("type"),
        review.get("commit_id"),
        review.get("state"),
        review.get("submitted_at"),
        review.get("updated_at"),
        review.get("body"),
    )


def _report_route_binding_matches(row):
    if "route" not in row:
        return row.get("provenance") in (None, "absent")
    route = row.get("route")
    if not isinstance(route, dict):
        return False
    binding = route.get("revisionBinding")
    if route.get("status") == "present":
        return (
            row.get("provenance") in (None, "present")
            and isinstance(binding, dict)
            and binding.get("headSha") == row.get("head")
            and binding.get("baseSha") == row.get("baseSha")
            and binding.get("baseRef") == row.get("base")
        )
    return (
        route.get("status") in (None, "absent")
        and row.get("provenance") in (None, "absent")
        and binding is None
    )


def _verified_comment_report_ids(
    evidence_rows, comments, collection_complete, reparsed_rows=None, review_bot=None,
    invalid_rows=None, current_head=None,
):
    if not collection_complete:
        return set(), {
            str(row.get("id")) if row.get("id") is not None else "__missing_id__"
            for row in evidence_rows if row.get("source") == "comment"
        }, set()
    comment_groups = {}
    for comment in comments:
        if isinstance(comment, dict) and comment.get("id") is not None:
            comment_groups.setdefault(str(comment["id"]), []).append(comment)
    comments_by_id = {
        comment_id: (
            rows[0]
            if len({_platform_comment_signature(row) for row in rows}) == 1
            else None
        )
        for comment_id, rows in comment_groups.items()
    }
    reparsed_groups = {}
    for row in reparsed_rows or []:
        if (
            isinstance(row, dict) and row.get("source") == "comment"
            and row.get("id") is not None
        ):
            reparsed_groups.setdefault(str(row["id"]), []).append(row)
    reparsed_by_id = {}
    for report_id, rows in reparsed_groups.items():
        if any(not _valid_report_row(row) for row in rows):
            reparsed_by_id[report_id] = None
            continue
        signatures = {_report_signature(row) for row in rows}
        reparsed_by_id[report_id] = rows[0] if len(signatures) == 1 else None

    verified, unverified, trust_boundary = set(), set(), set()
    evidence_groups = {}
    for row in evidence_rows:
        if row.get("source") != "comment":
            continue
        if row.get("id") is None:
            unverified.add("__missing_id__")
            continue
        evidence_groups.setdefault(str(row["id"]), []).append(row)
    for report_id, rows in evidence_groups.items():
        comment = comments_by_id.get(report_id)
        if not _trusted_report_comment(comment, review_bot):
            unverified.add(report_id)
            continue
        parsed = _comment_meta(comment) if comment else None
        if not parsed:
            unverified.add(report_id)
            continue
        marker, meta = parsed
        reparsed_for_id = reparsed_groups.get(report_id, [])
        if (
            meta.get("kind") == "trust-boundary"
            or any(row.get("kind") == "trust-boundary" for row in rows)
            or any(row.get("kind") == "trust-boundary" for row in reparsed_for_id)
        ):
            trust_boundary.add(report_id)
            continue
        if not _valid_report_metadata(meta) or any(
            not _valid_report_row(row) for row in rows
        ):
            unverified.add(report_id)
            continue
        platform_route = _platform_comment_route(comment, meta)
        platform_provenance = _platform_comment_provenance(comment)
        coverage = REV["_normalized_coverage"](meta, platform_provenance)
        reparsed = reparsed_by_id.get(report_id)
        evidence_signatures = {_report_signature(row) for row in rows}
        matches = len(evidence_signatures) == 1 and reparsed is not None
        for row in rows:
            expected_marker = "advisory" if row.get("advisory") is True else "meta"
            matches = matches and (
                marker == expected_marker
                and meta.get("head") == row.get("head")
                and meta.get("verdict") == row.get("state")
                and meta.get("mode") == row.get("mode")
                and meta.get("base") == row.get("base")
                and meta.get("baseSha") == row.get("baseSha")
                and meta.get("round") == row.get("round")
                and coverage == row.get("coverage")
                and meta.get("reviewedPaths") == row.get("reviewedPaths")
                and meta.get("reviewedPathsSource") == row.get("reviewedPathsSource")
                and meta.get("reviewedPathsStatus") == row.get("reviewedPathsStatus")
                and _report_signature(row) == _report_signature(reparsed)
                and _report_route_binding_matches(row)
                and _report_route_matches_comment(row, platform_route)
                and _report_route_matches_comment(reparsed, platform_route)
            )
        matches = matches and _report_route_binding_matches(reparsed)
        if matches:
            verified.add(report_id)
        else:
            unverified.add(report_id)
    def report_revision(row):
        revision = (row.get("head"), row.get("baseSha"), row.get("base"))
        return revision if all(isinstance(value, str) and value for value in revision) else None

    def is_blocking_report(row):
        return (
            isinstance(row, dict)
            and row.get("kind") != "trust-boundary"
            and row.get("advisory") is not True
            and row.get("benchmark") is not True
            and str(row.get("state") or "").lower() in ("needs-changes", "changes_requested")
        )

    def report_revisions(row):
        """Keep every revision implicated by a disputed report binding."""
        revisions = set()
        metadata_revision = report_revision(row)
        if metadata_revision is not None:
            revisions.add(metadata_revision)
        route = row.get("route")
        binding = route.get("revisionBinding") if isinstance(route, dict) else None
        if isinstance(binding, dict):
            bound_revision = (
                binding.get("headSha"),
                binding.get("baseSha"),
                binding.get("baseRef"),
            )
            if all(isinstance(value, str) and value for value in bound_revision):
                revisions.add(bound_revision)
        if (
            row.get("head") == current_head
            and is_blocking_report(row)
            and not _report_route_binding_matches(row)
        ):
            revisions.add(None)
        return revisions

    def revision_observations(row, observed_at):
        revisions = report_revisions(row)
        return (
            [(revision, observed_at) for revision in revisions]
            if revisions else [(None, observed_at)]
        )

    raw_blocking_observations = []
    raw_invalid_observations = []
    trusted_login = REV["_trusted_review_bot"](review_bot)
    parsed_report_ids = set(evidence_groups) | set(reparsed_groups)
    for report_id, raw_comments in comment_groups.items():
        if report_id in parsed_report_ids:
            continue
        for comment in raw_comments:
            user = comment.get("user") if isinstance(comment.get("user"), dict) else {}
            login = user.get("login")
            if (
                trusted_login is None
                or not isinstance(login, str)
                or login.lower() != trusted_login.lower()
            ):
                continue
            body = comment.get("body")
            if not isinstance(body, str):
                body = ""
            body = body.replace("\r\n", "\n")
            parsed = _comment_meta(comment)
            recognizable = REV["_recognizable_review_report"](body)
            assignment_receipt = ASSIGNMENT_RE.match(body) is not None
            dispatch_receipt = DISPATCH_RE.match(body) is not None
            edit_time = (
                comment.get("_commentLastEditedAt")
                if comment.get("_commentEditStatusKnown") is True
                else None
            )
            if not isinstance(edit_time, str) or not edit_time:
                created = comment.get("created_at")
                updated = comment.get("updated_at")
                edit_time = (
                    updated
                    if isinstance(created, str)
                    and isinstance(updated, str)
                    and updated != created
                    else None
                )
            edited = isinstance(edit_time, str) and bool(edit_time)
            if not recognizable and (
                not edited or assignment_receipt or dispatch_receipt
            ):
                continue
            unverified.add(report_id)
            observed_at = _timestamp(edit_time) or _timestamp(comment.get("created_at"))
            has_canonical_summary_heading = body.startswith(
                "<h3>Code Review Summary</h3>"
            )
            if edited or parsed is None or not has_canonical_summary_heading:
                raw_invalid_observations.append((None, observed_at))
                continue
            marker, meta = parsed
            provenance = _platform_comment_provenance(comment)
            route = REV["route"](provenance, meta)
            raw_row = dict(
                source="comment",
                actor="custom",
                head=meta.get("head"),
                baseSha=meta.get("baseSha"),
                base=meta.get("base"),
                state=meta.get("verdict"),
                provenance=route["status"],
                route=route,
            )
            metadata_valid = (
                _valid_report_metadata(meta)
                and REV["_valid_review_meta"](meta)
            )
            route_valid = (
                route["status"] in ("absent", "present")
                and REV["_positive_decision_route_valid"](raw_row)
            )
            if not metadata_valid or not route_valid:
                raw_invalid_observations.append((None, observed_at))
                continue
            if meta.get("kind") == "trust-boundary":
                trust_boundary.add(report_id)
                continue
            raw_row.update(
                id=comment.get("id"),
                submitted=comment.get("created_at"),
                advisory=marker == "advisory",
                benchmark=meta.get("benchmark") is True,
                kind=meta.get("kind"),
            )
            if is_blocking_report(raw_row):
                raw_blocking_observations.extend(
                    revision_observations(raw_row, observed_at)
                )

    blocking_observations = []
    new_report_ids = set(reparsed_groups) - set(evidence_groups)
    for report_id in new_report_ids:
        rows = reparsed_groups[report_id]
        reparsed = reparsed_by_id.get(report_id)
        if reparsed is None:
            unverified.add(report_id)
            for row in rows:
                if is_blocking_report(row):
                    blocking_observations.extend(
                        revision_observations(
                            row, _timestamp(row.get("submitted"))
                        )
                    )
            continue
        unverified.add(report_id)
        if reparsed.get("kind") == "trust-boundary":
            trust_boundary.add(report_id)
            continue
        if is_blocking_report(reparsed):
            blocking_observations.extend(
                revision_observations(
                    reparsed, _timestamp(reparsed.get("submitted"))
                )
            )

    # A first-read blocker that no longer reconciles on the second read is still
    # capable of superseding an older approval. Keep its revision and event time
    # for conservative decision reconciliation rather than silently dropping it.
    for report_id, rows in evidence_groups.items():
        for row in rows:
            incomplete_current_blocker = (
                row.get("head") == current_head
                and report_revision(row) is None
            )
            if is_blocking_report(row) and (
                report_id not in verified or incomplete_current_blocker
            ):
                blocking_observations.extend(
                    revision_observations(
                        row, _timestamp(row.get("submitted"))
                    )
                )

    invalid_observations = []
    for invalid in invalid_rows or []:
        if not isinstance(invalid, dict):
            continue
        invalid_id = (
            str(invalid["id"]) if invalid.get("id") is not None else "__missing_id__"
        )
        unverified.add(invalid_id)
        associated_rows = evidence_groups.get(invalid_id, [])
        if associated_rows:
            verified.discard(invalid_id)
        observed_at = (
            _timestamp(invalid.get("editedAt"))
            or _timestamp(invalid.get("submitted"))
        )
        associated_revisions = {
            revision
            for row in associated_rows
            for revision in report_revisions(row)
        }
        invalid_observations.extend(
            (revision, observed_at) for revision in associated_revisions
        )
        if not associated_revisions:
            invalid_observations.append((None, observed_at))

    for revision, observed_at in (
        blocking_observations + invalid_observations + raw_blocking_observations
        + raw_invalid_observations
    ):
        for report_id, rows in evidence_groups.items():
            if report_id not in verified:
                continue
            if not any(
                row.get("head") == current_head
                and str(row.get("state") or "").lower() == "approved"
                for row in rows
            ):
                continue
            if revision is not None and not any(
                report_revision(row) == revision for row in rows
            ):
                continue
            approved_times = [
                _timestamp(row.get("submitted"))
                for row in rows
                if row.get("head") == current_head
                and str(row.get("state") or "").lower() == "approved"
            ]
            if observed_at is None or not approved_times or any(
                approved_at is None or approved_at <= observed_at
                for approved_at in approved_times
            ):
                verified.discard(report_id)
                unverified.add(report_id)
    return verified, unverified, trust_boundary


def _workflow_attempt_footer_payload(body):
    body = body.rstrip()
    if not body.endswith("-->"):
        return None
    # Inspect the last comment only, without crossing an earlier closing delimiter.
    terminal = body[:-3].rsplit("-->", 1)[-1]
    _, opening, marker = terminal.partition("<!--")
    parts = marker.split(maxsplit=1)
    if not opening or parts[:1] != ["pr-review-attempt"]:
        return None
    return parts[1] if len(parts) == 2 else ""


def _workflow_marker_evidence(comments, review_bot=None, *, invalid_attempts=None):
    starts, failures = [], []
    for comment in comments or []:
        if not _trusted_report_comment(comment, review_bot):
            continue
        user = comment.get("user") if isinstance(comment.get("user"), dict) else {}
        login = user.get("login")
        body = comment.get("body")
        if not isinstance(body, str):
            continue
        body = body.replace("\r\n", "\n")
        progress = WORKFLOW_PROGRESS_RE.search(body)
        attempt = WORKFLOW_ATTEMPT_RE.search(body)
        match = progress or attempt
        payload_text = match[1] if match else None
        if not match and invalid_attempts is not None:
            payload_text = _workflow_attempt_footer_payload(body)
        if payload_text is None:
            continue
        try:
            payload = json.loads(payload_text)
        except (ValueError, TypeError, RecursionError):
            payload = None
        if not isinstance(payload, dict):
            payload = {}
        head = payload.get("head")
        base_sha = payload.get("baseSha")
        base_ref = _safe_ref(payload.get("base"))
        identity = {}
        if invalid_attempts is not None and attempt:
            identity = {key: payload[key] for key in ("commentId", "dispatchId", "runId") if key in payload}
        if (
            not match
            or not isinstance(head, str) or not GIT_SHA_RE.fullmatch(head)
            or not isinstance(base_sha, str) or not GIT_SHA_RE.fullmatch(base_sha)
            or base_ref is None
            or (not progress and payload.get("outcome") != "failed")
            or any(type(value) is not int or value < 0 for value in identity.values())
        ):
            if invalid_attempts is not None and not progress:
                # The capture can compare this occurrence with other copies of the same comment.
                invalid_attempts.append(dict(id=comment.get("id"), actor="custom", submitted=comment.get("created_at"),
                                             benchmark=True if payload.get("trigger") == "benchmark" else None))
            continue
        common = dict(
            id=comment.get("id"),
            reviewer="custom",
            head=head,
            baseSha=base_sha,
            baseRef=base_ref,
            trigger="benchmark" if payload.get("trigger") == "benchmark" else None,
        )
        if progress:
            started_at = payload.get("startedAt") or comment.get("created_at")
            active = False
            if isinstance(started_at, str):
                try:
                    parsed_time = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
                    if parsed_time.tzinfo is None:
                        parsed_time = parsed_time.replace(tzinfo=timezone.utc)
                    age = (datetime.now(timezone.utc) - parsed_time).total_seconds()
                    active = 0 <= age <= WORKFLOW_PROGRESS_MAX_AGE_SECONDS
                except ValueError:
                    active = False
            starts.append(dict(
                **common,
                at=started_at,
                active=active,
                source="workflow_progress",
            ))
        else:
            claim_digest = None
            if identity:
                canonical = json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("ascii")
                claim_digest = hashlib.sha256(canonical).hexdigest()
            failures.append(dict(
                **common,
                actor=login,
                at=comment.get("created_at"),
                category=_safe_failure_category(
                    payload.get("failureCategory") or "failure"
                ),
                source="workflow_attempt",
                **({"claimDigest": claim_digest} if claim_digest is not None else {}),
            ))
    return starts, failures


def _failure_category(failure):
    raw = failure.get("category") or failure.get("failure_category") or failure.get("kind")
    if raw == "unable_to_review":
        return "failure"
    if isinstance(raw, str) and raw in SAFE_FAILURE_CATEGORIES:
        return raw
    return _failure_text_category(raw)


def _safe_failure_category(value):
    if isinstance(value, str) and value in SAFE_FAILURE_CATEGORIES:
        return value
    return _failure_text_category(value)


def _failure_text_category(value):
    if not isinstance(value, str):
        return "unknown"
    if QUOTA_RE.search(value):
        return "quota"
    if RATE_LIMIT_RE.search(value):
        return "rate-limit"
    if HTTP_429_RE.search(value):
        return "http-429"
    return "unknown"


def _safe_ref(value):
    if isinstance(value, (str, int)) and re.fullmatch(r"[A-Za-z0-9_.:/#-]{1,120}", str(value)):
        return str(value)
    return None


def _report_rows(snapshot):
    rows = []
    evidence = snapshot.get("evidence")
    if isinstance(evidence, list):
        raw_rows = evidence
    elif isinstance(evidence, dict):
        raw_rows = evidence.get("evidence", snapshot.get("reviews", []))
    else:
        raw_rows = snapshot.get("reviews", [])
    for row in raw_rows or []:
        if not isinstance(row, dict):
            continue
        rows.append(dict(row))
    return rows


def _current_revision_digest(snapshot):
    evidence = snapshot.get("evidence") or {}
    values = (
        snapshot.get("head") if "head" in snapshot else evidence.get("head"),
        snapshot.get("baseSha") if "baseSha" in snapshot else evidence.get("baseSha"),
        snapshot.get("baseRef") if "baseRef" in snapshot else evidence.get("baseRef"),
    )
    if not all(isinstance(value, str) and value for value in values):
        return None
    payload = json.dumps(list(values), ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _pr_revision_tuple(pr):
    if not isinstance(pr, dict):
        return None
    head_obj = pr.get("head")
    head = head_obj.get("sha") if isinstance(head_obj, dict) else None
    base = pr.get("base") if isinstance(pr.get("base"), dict) else {}
    base_sha, base_ref = base.get("sha"), base.get("ref")
    if (
        not isinstance(head, str) or not GIT_SHA_RE.fullmatch(head)
        or not isinstance(base_sha, str) or not GIT_SHA_RE.fullmatch(base_sha)
        or not isinstance(base_ref, str) or not base_ref
    ):
        return None
    return head, base_sha, base_ref


def _pr_head_sha(pr):
    head = pr.get("head") if isinstance(pr, dict) else None
    return head.get("sha") if isinstance(head, dict) else None


def _pr_base(pr):
    base = pr.get("base") if isinstance(pr, dict) else None
    return base if isinstance(base, dict) else {}


def _complete_paths(items):
    if not isinstance(items, list):
        return None
    destinations = set()
    previous_paths = set()
    paths = set()
    for item in items:
        if not isinstance(item, dict):
            return None
        path = item.get("filename")
        if not isinstance(path, str) or not path or path in destinations:
            return None
        destinations.add(path)
        paths.add(path)
        previous = item.get("previous_filename")
        if item.get("status") == "renamed":
            if (
                not isinstance(previous, str) or not previous
                or previous == path or previous in previous_paths
            ):
                return None
            previous_paths.add(previous)
            paths.add(previous)
        elif previous is not None:
            if (
                not isinstance(previous, str) or not previous
                or previous == path or previous in previous_paths
            ):
                return None
            previous_paths.add(previous)
            paths.add(previous)
    return sorted(paths)


def _compare_scope_paths(repo, base_sha, head_sha, *, get_json=None):
    if (
        not isinstance(base_sha, str) or not GIT_SHA_RE.fullmatch(base_sha)
        or not isinstance(head_sha, str) or not GIT_SHA_RE.fullmatch(head_sha)
    ):
        return None
    read = get_json or _json
    comparison = read(
        f"repos/{repo}/compare/{base_sha}...{head_sha}?per_page=100&page=1"
    )
    if not isinstance(comparison, dict):
        return None
    base_commit = comparison.get("base_commit")
    head_commit = read(f"repos/{repo}/commits/{head_sha}")
    if (
        not isinstance(base_commit, dict)
        or base_commit.get("sha") != base_sha
        or not isinstance(head_commit, dict)
        or head_commit.get("sha") != head_sha
    ):
        return None
    files = comparison.get("files")
    if not isinstance(files, list) or len(files) >= COMPARE_FILE_LIMIT:
        return None
    paths = _complete_paths(files)
    if paths is None:
        return None
    return dict(files=files, paths=paths)


def has_attested_scope(report, paths):
    reviewed = _validated_scope_paths(report.get("reviewedPaths"))
    return (reviewed is not None
            and report.get("reviewedPathsSource") == "reviewer_inspection_attestation_v1"
            and set(paths).issubset(reviewed))


def _assignment(snapshot, events, comments, review_bot=None):
    explicit = snapshot.get("assignment") or {}
    names = set(explicit.get("reviewers") or [])
    sources = set(explicit.get("sources") or [])
    records = []
    dispatch_observations = []
    current_digest = _current_revision_digest(snapshot)
    repo_id = snapshot.get("repoId")
    number = snapshot.get("number")
    expected_repo_id = str(repo_id) if isinstance(repo_id, (str, int)) else None
    expected_number = str(number) if isinstance(number, int) and not isinstance(number, bool) else None
    for comment in comments or []:
        if not isinstance(comment, dict):
            continue
        if not _trusted_report_comment(comment, review_bot):
            continue
        body = comment.get("body")
        if not isinstance(body, str):
            continue
        assignment = ASSIGNMENT_RE.match(body)
        if assignment and (
            assignment[1] == expected_repo_id and assignment[2] == expected_number
        ):
            reviewer = LABEL_REVIEWERS.get(assignment[3])
            if reviewer:
                names.add(reviewer)
                sources.add("assignment_receipt")
                records.append(dict(id=comment.get("id"), reviewer=reviewer, at=comment.get("created_at")))
        dispatch = DISPATCH_RE.match(body)
        if dispatch and (
            dispatch[1] == expected_repo_id and dispatch[2] == expected_number
        ):
            reviewer = LABEL_REVIEWERS.get(dispatch[3])
            if reviewer:
                status_line = body.splitlines()[1] if len(body.splitlines()) > 1 else ""
                if status_line.startswith("Dispatch recorded."):
                    receipt_kind = "recorded"
                elif status_line.startswith("Dispatch pending for "):
                    receipt_kind = "pending"
                else:
                    receipt_kind = "malformed"
                run_match = re.search(r"(?m)^Run: ([1-9][0-9]*)$", body)
                dispatch_observations.append(dict(
                    id=comment.get("id"),
                    reviewer=reviewer,
                    revisionDigest=dispatch[4],
                    currentRevisionMatch=(dispatch[4] == current_digest) if current_digest else None,
                    receiptKind=receipt_kind,
                    runId=run_match.group(1) if run_match else None,
                    at=comment.get("created_at"),
                ))
                sources.add("dispatch_receipt")

    dispatch_groups = {}
    for row in dispatch_observations:
        dispatch_groups.setdefault(
            (row["reviewer"], row["revisionDigest"]), []
        ).append(row)
    dispatches = []
    dispatch_conflict = False
    for (reviewer, revision_digest), observations in dispatch_groups.items():
        pending = [row for row in observations if row["receiptKind"] == "pending"]
        recorded = [row for row in observations if row["receiptKind"] == "recorded"]
        malformed = [row for row in observations if row["receiptKind"] == "malformed"]
        valid = (
            not malformed
            and (
                len(observations) == 1
                and (len(pending) == 1 or len(recorded) == 1)
                or len(observations) == 2
                and len(pending) == 1
                and len(recorded) == 1
                and pending[0].get("runId") is not None
                and pending[0].get("runId") == recorded[0].get("runId")
            )
        )
        if not valid:
            dispatch_conflict = True
        representative = (recorded or pending or observations)[-1]
        dispatches.append(dict(
            id=representative.get("id"),
            reviewer=reviewer,
            revisionDigest=revision_digest,
            currentRevisionMatch=representative.get("currentRevisionMatch"),
            recorded=bool(recorded) and valid,
            receiptIds=[row.get("id") for row in observations],
            receiptStatus=(
                "conflict" if not valid else
                "recorded" if recorded else "pending"
            ),
            at=representative.get("at"),
        ))

    current_labels = snapshot.get("labels") or []
    for label in current_labels:
        prefix, _, suffix = label.partition(":")
        if prefix == "reviewer" and suffix in LABEL_REVIEWERS:
            names.add(LABEL_REVIEWERS[suffix])
            sources.add("reviewer_label")
    for event in events:
        if event.get("event") != "labeled":
            continue
        label = (event.get("label") or {}).get("name", "")
        prefix, _, suffix = label.partition(":")
        if prefix == "reviewer" and suffix in LABEL_REVIEWERS:
            names.add(LABEL_REVIEWERS[suffix])
            sources.add("reviewer_label_history")
    if explicit.get("status") and explicit.get("status") != "unknown":
        status = explicit["status"]
    elif records:
        status = "receipt"
    elif current_labels or "reviewer_label_history" in sources:
        status = "labels"
    else:
        status = "unknown"
    receipt_secondaries = sorted({row["reviewer"] for row in records if row["reviewer"] != "copilot"})
    dispatch_secondaries = sorted({row["reviewer"] for row in dispatches if row["reviewer"] != "copilot"})
    current_dispatch_secondaries = sorted({
        row["reviewer"] for row in dispatches
        if row["reviewer"] != "copilot" and row.get("currentRevisionMatch") is True
    })
    label_secondaries = sorted({name for name in names if name != "copilot"})
    receipt_conflict = (
        dispatch_conflict
        or len(receipt_secondaries) > 1
        or (
            bool(receipt_secondaries)
            and bool(dispatch_secondaries)
            and set(receipt_secondaries) != set(dispatch_secondaries)
        )
        or len(current_dispatch_secondaries) > 1
        or (
            not receipt_secondaries
            and bool(current_dispatch_secondaries)
            and bool(label_secondaries)
            and set(current_dispatch_secondaries) != set(label_secondaries)
        )
    )
    if len(receipt_secondaries) == 1 and not receipt_conflict:
        pair_reviewers = sorted({"copilot", receipt_secondaries[0]})
        pair_status = "assignment_receipt"
    elif not receipt_conflict and not receipt_secondaries and len(names) == 2 and "copilot" in names:
        pair_reviewers = sorted(names)
        pair_status = "two_reviewer_assignment"
    else:
        pair_reviewers = []
        pair_status = "unknown"
    return dict(
        status=status,
        reviewers=sorted(names),
        pairReviewers=pair_reviewers,
        pairStatus=pair_status,
        receiptConflict=receipt_conflict,
        sources=sorted(sources),
        records=records,
        dispatches=dispatches,
    )


def _normalized_reviews(snapshot, review_bot=None):
    raw_rows = _report_rows(snapshot)
    raw_comments = (snapshot.get("comments") or [])
    verified_comment_ids = snapshot.get("verifiedCommentReportIds")
    verified_comment_ids = (
        {str(value) for value in verified_comment_ids}
        if verified_comment_ids is not None else None
    )
    unverified_comment_ids = {
        str(value) for value in snapshot.get("unverifiedCommentReportIds") or []
    }
    trust_boundary_ids = set()
    for comment in raw_comments:
        if not isinstance(comment, dict):
            continue
        parsed = _comment_meta(comment)
        if parsed and parsed[1].get("kind") == "trust-boundary":
            trust_boundary_ids.add(comment.get("id"))

    filtered = []
    excluded_unverified = 0
    for row in raw_rows:
        if row.get("source") == "comment" and row.get("id") in trust_boundary_ids:
            continue
        if (
            row.get("source") == "comment"
            and verified_comment_ids is not None
            and str(row.get("id")) not in verified_comment_ids
        ):
            comment_id = str(row.get("id")) if row.get("id") is not None else "__missing_id__"
            excluded_unverified += comment_id in unverified_comment_ids
            continue
        if row.get("source") == "comment" and not _report_route_binding_matches(row):
            excluded_unverified += 1
            continue
        if str(row.get("state") or "").lower() == "pending":
            continue
        reviewer = "custom" if row.get("actor") == "custom" else _reviewer(row.get("actor"), review_bot)
        if not reviewer:
            continue
        advisory = row.get("advisory") is True
        benchmark = row.get("benchmark") is True
        filtered.append(dict(
            source=row.get("source"),
            id=row.get("id"),
            reviewer=reviewer,
            advisory=advisory,
            benchmark=benchmark,
            executionOnly=advisory or benchmark,
            head=row.get("head"),
            submitted=row.get("submitted"),
            state=row.get("state"),
            round=row.get("round"),
            mode=row.get("mode"),
            base=row.get("base"),
            baseSha=row.get("baseSha"),
            coverage=row.get("coverage"),
            current=row.get("current"),
            reviewedPaths=row.get("reviewedPaths"),
            reviewedPathsSource=row.get("reviewedPathsSource"),
            reviewedPathsStatus=row.get("reviewedPathsStatus"),
            trigger=row.get("trigger"),
            route=row.get("route"),
        ))
    unique, duplicates = _dedupe(filtered, _row_key)
    report_comment_ids = {
        row.get("id") for row in raw_rows if row.get("source") == "comment"
    }
    return unique, duplicates, len(trust_boundary_ids & report_comment_ids), excluded_unverified


def _scope_paths(path_map, head, base_sha=None, base_ref=None):
    if base_sha and base_ref:
        return path_map.get(f"{head}@{base_sha}@{base_ref}")
    if base_sha:
        return path_map.get(f"{head}@{base_sha}")
    return path_map.get(head)


def _validated_scope_paths(value):
    if (
        not isinstance(value, list)
        or any(not isinstance(path, str) or not path for path in value)
        or len(value) != len(set(value))
    ):
        return None
    return sorted(value)


def _scope_inventory_key(head, base_sha=None, base_ref=None):
    if base_sha and base_ref:
        return f"{head}@{base_sha}@{base_ref}"
    if base_sha:
        return f"{head}@{base_sha}"
    return head


def _scope_for(
    reviewer, head, target_base_sha, target_base_ref, rows, annotations,
    path_map, current_head, current_base, current_base_ref,
):
    by_review = {
        str(row.get("id")): row for row in rows
        if row.get("source") == "review" and row.get("id") is not None
    }
    paths = set()
    for item in annotations:
        parent = by_review.get(str(item.get("reviewId")))
        if not parent or parent.get("reviewer") != reviewer or parent.get("head") != head:
            continue
        if parent.get("source") == "review":
            # Native GitHub reviews expose a head SHA, not the review-time base tuple.
            continue
        if parent.get("source") != "comment":
            continue
        if parent.get("baseSha") != target_base_sha or parent.get("base") != target_base_ref:
            continue
        if item.get("path"):
            paths.add(item["path"])
    full_reports = [
        r for r in rows if r["reviewer"] == reviewer and r["head"] == head
        and r.get("source") == "comment" and not r.get("executionOnly")
        and r.get("mode") == "full"
        and str(r.get("state") or "").lower() != "incomplete"
        and r.get("coverage") in (None, "COMPLETE")
        and r.get("baseSha") == target_base_sha and r.get("base") == target_base_ref
    ]
    is_current_revision = (
        head == current_head
        and target_base_sha == current_base
        and target_base_ref == current_base_ref
    )
    eligible_reports = [
        r for r in full_reports
        if not is_current_revision or r.get("current") is True
    ]
    expected = _validated_scope_paths(
        _scope_paths(path_map, head, target_base_sha, target_base_ref)
    )
    inventory_present = expected is not None
    if expected is None:
        expected = []
    attested_reports = [
        report for report in eligible_reports
        if isinstance(report.get("reviewedPaths"), list)
        and report.get("reviewedPathsSource") == "reviewer_inspection_attestation_v1"
    ]
    complete_report = next(
        (
            report for report in attested_reports
            if has_attested_scope(report, expected)
        ),
        None,
    )
    report = complete_report or max(
        attested_reports,
        key=lambda item: len(set(expected) & set(item["reviewedPaths"])),
        default=None,
    )
    if (
        report is None
        and any(
            item.get("reviewedPathsStatus") in (
                "unknown_size_limit",
                "unknown_inspection_attestation",
            )
            for item in eligible_reports
        )
    ):
        return dict(
            status="unknown",
            source=(
                "publisher_scope_attestation_omitted_size_limit"
                if any(
                    item.get("reviewedPathsStatus") == "unknown_size_limit"
                    for item in eligible_reports
                )
                else "publisher_scope_attestation_missing_or_invalid"
            ),
            expectedFiles=len(expected) if inventory_present else None,
            coveredFiles=0,
            coveredPaths=[],
            uncoveredPaths=None,
        )
    if report and inventory_present:
        inspected = report.get("reviewedPaths")
        if isinstance(inspected, list):
            covered = sorted(set(expected) & set(inspected))
            uncovered = sorted(set(expected) - set(inspected))
            if not uncovered:
                return dict(
                    status="complete",
                    source="platform_verified_full_mode_revision_bound_paths",
                    expectedFiles=len(expected),
                    coveredFiles=len(expected),
                    coveredPaths=expected,
                    uncoveredPaths=[],
                )
            return dict(
                status="partial",
                source="full_report_inspected_paths_incomplete",
                expectedFiles=len(expected),
                coveredFiles=len(covered),
                coveredPaths=covered,
                uncoveredPaths=uncovered,
            )
    if expected and paths:
        return dict(
            status="partial",
            source="review_annotations_only",
            expectedFiles=len(expected),
            coveredFiles=len(paths & set(expected)),
            coveredPaths=sorted(paths & set(expected)),
            uncoveredPaths=sorted(set(expected) - paths),
        )
    return dict(
        status="unknown",
        source="no_exact_scope_attestation",
        expectedFiles=len(expected) if expected else None,
        coveredFiles=len(paths),
        coveredPaths=sorted(paths),
        uncoveredPaths=None,
    )


def analyze(snapshot):
    """Reconcile a normalized read-only evidence bundle into per-reviewer coverage."""
    repo = snapshot.get("repo", "unknown")
    number = snapshot.get("number")
    evidence = snapshot.get("evidence") or {}
    head = snapshot.get("head") if "head" in snapshot else evidence.get("head")
    base_sha = snapshot.get("baseSha") if "baseSha" in snapshot else evidence.get("baseSha")
    base_ref = snapshot.get("baseRef") if "baseRef" in snapshot else evidence.get("baseRef")
    raw_events = snapshot.get("events") or []
    events, duplicate_events = _dedupe(raw_events, _event_key)
    comments = snapshot.get("comments") or []
    review_bot = snapshot.get("reviewBot")
    assignment = _assignment(snapshot, events, comments, review_bot)
    workflow_starts, workflow_failures = _workflow_marker_evidence(comments, review_bot)
    reviews, duplicate_reports, trust_boundary_reports, unverified_comment_reports = _normalized_reviews(
        snapshot, review_bot
    )

    raw_annotations = []
    review_by_id = {
        str(row.get("id")): row for row in reviews
        if row.get("source") == "review" and row.get("id") is not None
    }
    for item in snapshot.get("annotations") or []:
        parent = review_by_id.get(str(item.get("reviewId")))
        raw_annotations.append(dict(
            id=item.get("id"),
            reviewer=item.get("reviewer") or (parent or {}).get("reviewer"),
            reviewId=item.get("reviewId"),
            head=(parent or {}).get("head") or item.get("head"),
            path=item.get("path"),
            line=item.get("line") or item.get("original_line"),
            body=item.get("body"),
            source=item.get("source") or "review",
        ))
    check_annotations = []
    for item in snapshot.get("checkAnnotations") or []:
        check_annotations.append(dict(
            id=item.get("id"),
            checkRunId=item.get("checkRunId"),
            reviewer=item.get("reviewer"),
            reviewId=None,
            head=item.get("head"),
            path=item.get("path"),
            line=(
                item.get("line")
                if "line" in item else item.get("start_line")
            ),
            startColumn=(
                item.get("startColumn")
                if "startColumn" in item else item.get("start_column")
            ),
            endLine=item.get("endLine") if "endLine" in item else item.get("end_line"),
            endColumn=(
                item.get("endColumn")
                if "endColumn" in item else item.get("end_column")
            ),
            title=item.get("title"),
            annotationLevel=(
                item.get("annotationLevel")
                if "annotationLevel" in item else item.get("annotation_level")
            ),
            body=item.get("body") if "body" in item else item.get("message"),
            source="check",
        ))
    inline_unique, duplicate_annotations = _dedupe(raw_annotations, _annotation_key)
    check_unique, duplicate_check_annotations = _dedupe(check_annotations, _annotation_key)
    all_annotations = inline_unique + check_unique
    fingerprints = {}
    cross_source_duplicates = 0
    for item in all_annotations:
        key = _annotation_fingerprint(item)
        sources = fingerprints.setdefault(key, set())
        if sources and item.get("source") not in sources:
            cross_source_duplicates += 1
        sources.add(item.get("source"))
    annotations = inline_unique

    checks, duplicate_checks, collected_unbound_checks = _dedupe_checks(
        snapshot.get("checks") or []
    )
    collector_duplicate_checks = snapshot.get("collectorDuplicateChecks", 0)
    malformed_collector_duplicate_count = (
        not isinstance(collector_duplicate_checks, int)
        or isinstance(collector_duplicate_checks, bool)
        or collector_duplicate_checks < 0
    )
    if malformed_collector_duplicate_count:
        collector_duplicate_checks = 0
    duplicate_checks += collector_duplicate_checks
    failures = list(
        snapshot.get("failures") or (snapshot.get("evidence") or {}).get("failures") or []
    ) + workflow_failures
    failure_rows = []
    for item in failures:
        failure_rows.append(dict(
            reviewer=(
                item.get("reviewer")
                if item.get("source") in ("workflow_attempt", "workflow_progress")
                else _reviewer(item.get("actor"), review_bot)
            ),
            head=item.get("head"),
            category=_failure_category(item),
            id=item.get("id"),
            source=item.get("source") or "review",
            baseSha=item.get("baseSha"),
            baseRef=item.get("baseRef"),
            evidenceGap=item.get("evidenceGap"),
            at=item.get("at") or item.get("submitted"),
        ))
    for check in checks:
        if check.get("reviewer") and check.get("conclusion") in ("failure", "timed_out"):
            failure_rows.append(dict(
                reviewer=check["reviewer"],
                head=check.get("head"),
                category=_safe_failure_category(check.get("failureCategory") or "check_failure"),
                id=check.get("id"),
                source="check_run",
                at=check.get("completedAt"),
            ))

    policy = snapshot.get("policy") or {}
    eligibility = policy.get("eligibility") or {}
    expected_from_policy = policy.get("expectedReviewers")
    if isinstance(expected_from_policy, list):
        policy_pair = sorted(set(expected_from_policy))
        if len(policy_pair) == 2 and "copilot" in policy_pair:
            expected = policy_pair
            expectation_status = "policy"
        else:
            expected = []
            expectation_status = "policy_pair_ambiguous"
    elif assignment["pairReviewers"]:
        expected = assignment["pairReviewers"]
        expectation_status = "assignment_evidence"
    else:
        expected = []
        expectation_status = "unknown"
    eligibility_by_reviewer = eligibility.get("reviewers") or {}

    explicit_first_revision = snapshot.get("firstRoundRevision")
    explicit_first_revision = explicit_first_revision if isinstance(explicit_first_revision, dict) else {}
    first_head = snapshot.get("firstRoundHead") or explicit_first_revision.get("head")
    first_base_sha = snapshot.get("firstRoundBaseSha") or explicit_first_revision.get("baseSha")
    first_base_ref = snapshot.get("firstRoundBaseRef") or explicit_first_revision.get("baseRef")
    first_head_source = snapshot.get("firstRoundHeadSource")
    if first_head:
        first_head_source = first_head_source or "provided_revision_anchor"
    round_one = [
        r for r in reviews
        if r.get("round") == 1
        and r.get("mode") != "trust-boundary"
        and not r.get("executionOnly")
        and not REV["_is_incomplete_row"](r)
    ]
    if not first_head:
        anchored_rows = [
            r for r in round_one
            if isinstance(r.get("head"), str)
            and isinstance(r.get("baseSha"), str)
            and isinstance(r.get("base"), str)
            and (not first_base_sha or r.get("baseSha") == first_base_sha)
            and (not first_base_ref or r.get("base") == first_base_ref)
        ]
        revisions = {
            (r["head"], r["baseSha"], r["base"])
            for r in anchored_rows
        }
        if len(revisions) == 1:
            first_head, first_base_sha, first_base_ref = next(iter(revisions))
            first_head_source = "custom_round_metadata"
    if first_head and (not first_base_sha or not first_base_ref):
        anchored_rows = [
            r for r in round_one
            if r.get("head") == first_head
            and isinstance(r.get("baseSha"), str)
            and isinstance(r.get("base"), str)
            and (not first_base_sha or r.get("baseSha") == first_base_sha)
            and (not first_base_ref or r.get("base") == first_base_ref)
        ]
        revisions = {
            (r["baseSha"], r["base"])
            for r in anchored_rows
        }
        if len(revisions) == 1:
            inferred_base_sha, inferred_base_ref = next(iter(revisions))
            first_base_sha = first_base_sha or inferred_base_sha
            first_base_ref = first_base_ref or inferred_base_ref
            first_head_source = first_head_source or "custom_round_metadata"
    first_revision_known = bool(first_head and first_base_sha and first_base_ref)

    raw_path_map = snapshot.get("scopePathsByHead")
    path_map = {
        key: validated
        for key, value in (raw_path_map.items() if isinstance(raw_path_map, dict) else [])
        if isinstance(key, str)
        and (validated := _validated_scope_paths(value)) is not None
    }
    supplied_final_paths = _validated_scope_paths(snapshot.get("changedPaths"))
    final_inventory_key = (
        _scope_inventory_key(head, base_sha, base_ref)
        if isinstance(head, str) and isinstance(base_sha, str) and isinstance(base_ref, str)
        else None
    )
    exact_mapped_paths = _validated_scope_paths(
        path_map.get(final_inventory_key)
        if final_inventory_key is not None else None
    )
    exact_mapped_inventory = exact_mapped_paths is not None
    final_paths = (
        supplied_final_paths
        if supplied_final_paths is not None
        else exact_mapped_paths
    )
    inventory_complete = snapshot.get("changedPathsComplete")
    if inventory_complete is None:
        inventory_complete = (
            supplied_final_paths is not None
            or exact_mapped_inventory
        )
    inventory_complete = inventory_complete is True
    if final_inventory_key is not None:
        if inventory_complete and final_paths is not None:
            path_map[final_inventory_key] = final_paths
            if isinstance(head, str) and head:
                path_map.setdefault(head, final_paths)
                if isinstance(base_sha, str) and base_sha:
                    path_map.setdefault(f"{head}@{base_sha}", final_paths)
        else:
            # A saved path list cannot override an explicitly incomplete current
            # collection, even when it was keyed to the same current revision.
            path_map.pop(final_inventory_key, None)

    requests = []
    for event in events:
        if event.get("event") == "review_requested":
            reviewer = _reviewer(event.get("requested_reviewer"), review_bot)
            event_base_sha = event.get("base_sha") or event.get("baseSha")
            event_base_ref = event.get("base_ref") or event.get("baseRef")
            requests.append(dict(
                id=event.get("id"),
                reviewer=reviewer,
                at=event.get("created_at"),
                head=event.get("head_sha"),
                baseSha=event_base_sha,
                baseRef=event_base_ref,
            ))
    for login in snapshot.get("requestedReviewers") or []:
        reviewer = _reviewer(login, review_bot)
        if reviewer:
            requests.append(dict(id=None, reviewer=reviewer, at=None, source="current_state"))
    if all(isinstance(value, str) and value for value in (head, base_sha, base_ref)):
        for dispatch in assignment["dispatches"]:
            if (
                dispatch.get("recorded") is True
                and dispatch.get("currentRevisionMatch") is True
            ):
                requests.append(dict(
                    id=dispatch.get("id"),
                    reviewer=dispatch.get("reviewer"),
                    at=dispatch.get("at"),
                    head=head,
                    baseSha=base_sha,
                    baseRef=base_ref,
                    source="dispatch_receipt",
                ))
    starts = list(workflow_starts)
    for event in events:
        if event.get("event") == "copilot_work_started":
            starts.append(dict(
                id=event.get("id"),
                reviewer="copilot",
                at=event.get("created_at"),
                head=event.get("head_sha"),
                source="timeline_start",
                active=True,
            ))
    for check in checks:
        if check.get("status") in ("queued", "in_progress") or check.get("startedAt"):
            starts.append(dict(id=check.get("id"), reviewer=check.get("reviewer"), at=check.get("startedAt"),
                               head=check.get("head"), status=check.get("status"),
                               conclusion=check.get("conclusion"), source="check_run"))

    reviewer_names = sorted(
        set(expected)
        | set(assignment["reviewers"])
        | {r["reviewer"] for r in reviews}
        | {f["reviewer"] for f in failure_rows if f["reviewer"]}
        | {c.get("reviewer") for c in checks if c.get("reviewer")}
        | {s.get("reviewer") for s in starts if s.get("reviewer")}
        | {r.get("reviewer") for r in requests if r.get("reviewer")}
    )

    final_revision_known = bool(
        isinstance(head, str) and head
        and isinstance(base_sha, str) and base_sha
        and isinstance(base_ref, str) and base_ref
    )
    final_head_known = isinstance(head, str) and bool(head)

    def matches_final_revision(row):
        if not head or row.get("head") != head:
            return False
        if row.get("source") in ("workflow_attempt", "workflow_progress"):
            return row.get("baseSha") == base_sha and row.get("baseRef") == base_ref
        if row.get("source") == "comment":
            return (
                final_revision_known
                and row.get("baseSha") == base_sha
                and row.get("base") == base_ref
            )
        # Native reviews, checks and timeline events only identify a head. They do not
        # positively bind the observation to the base revision used at review time.
        return False

    def matches_first_round(row):
        if not first_revision_known or row.get("head") != first_head:
            return False
        if row.get("source") == "comment":
            return row.get("baseSha") == first_base_sha and row.get("base") == first_base_ref
        return False

    def request_matches_final_revision(row):
        return (
            final_revision_known
            and row.get("head") == head
            and row.get("baseSha") == base_sha
            and row.get("baseRef") == base_ref
        )

    first_reports_by_reviewer = {
        reviewer: [
            r for r in reviews
            if r["reviewer"] == reviewer and not r.get("executionOnly")
            and not REV["_is_incomplete_row"](r)
            and matches_first_round(r)
        ]
        for reviewer in reviewer_names
    }
    copilot_push = policy.get("copilotReviewOnPush")

    def copilot_first_round_only_exemption(final_request_count):
        return (
            copilot_push is False
            and isinstance(first_head, str) and bool(first_head)
            and final_head_known and head != first_head
            and final_request_count == 0
        )

    reviewer_rows = []
    provider_failure_categories = {}
    for reviewer in reviewer_names:
        own = [r for r in reviews if r["reviewer"] == reviewer]
        failures_for = [f for f in failure_rows if f["reviewer"] == reviewer]
        final_failures = [f for f in failures_for if matches_final_revision(f)]
        confirmed_final_failures = [f for f in final_failures if not f.get("evidenceGap")]
        checks_for = [c for c in checks if c.get("reviewer") == reviewer]
        final_checks = [c for c in checks_for if matches_final_revision(c)]
        request_count = sum(x.get("reviewer") == reviewer for x in requests)
        final_request_count = sum(
            1 for x in requests
            if x.get("reviewer") == reviewer and request_matches_final_revision(x)
        )
        start_count = sum(x.get("reviewer") == reviewer for x in starts)
        final_start_count = sum(
            x.get("reviewer") == reviewer and matches_final_revision(x) for x in starts
        )
        unbound_start_count = sum(
            x.get("reviewer") == reviewer and not x.get("head") for x in starts
        )
        first_reports = first_reports_by_reviewer.get(reviewer, [])
        final_reports = [
            r for r in own
            if not r.get("executionOnly") and r.get("current") is True
            and not REV["_is_incomplete_row"](r)
            and matches_final_revision(r)
        ]
        final_execution_only_reports = [
            r for r in own
            if r.get("executionOnly") and r.get("current") is True
            and not REV["_is_incomplete_row"](r)
            and matches_final_revision(r)
        ]
        first_execution_only_reports = [
            r for r in own
            if r.get("executionOnly") and not REV["_is_incomplete_row"](r)
            and matches_first_round(r)
        ]
        first_incomplete_reports = [
            r for r in own if REV["_is_incomplete_row"](r)
            and (
                matches_first_round(r)
                or not first_revision_known and r.get("round") == 1
            )
        ]
        final_incomplete_reports = [
            r for r in own
            if r.get("current") is True
            and REV["_is_incomplete_row"](r)
            and matches_final_revision(r)
        ]
        first_incomplete_blockers = [
            r for r in first_incomplete_reports
            if not r.get("executionOnly")
            and str(r.get("state") or "").lower() in ("needs-changes", "changes_requested")
        ]
        final_incomplete_blockers = [
            r for r in final_incomplete_reports
            if not r.get("executionOnly")
            and str(r.get("state") or "").lower() in ("needs-changes", "changes_requested")
        ]
        final_advisory_reports = [
            r for r in final_execution_only_reports if r.get("advisory")
        ]
        final_benchmark_reports = [
            r for r in final_execution_only_reports if r.get("benchmark")
        ]
        first_advisory_reports = [
            r for r in first_execution_only_reports if r.get("advisory")
        ]
        first_benchmark_reports = [
            r for r in first_execution_only_reports if r.get("benchmark")
        ]
        first_scope = (
            _scope_for(
                reviewer, first_head, first_base_sha, first_base_ref, reviews,
                annotations, path_map, head, base_sha, base_ref,
            )
            if first_revision_known
            else dict(status="unknown", source="first_revision_binding_unknown")
        )
        final_scope = (
            _scope_for(
                reviewer, head, base_sha, base_ref, reviews, annotations,
                path_map, head, base_sha, base_ref,
            )
            if head else dict(status="unknown", source="final_revision_unknown")
        )
        if first_execution_only_reports and not first_reports:
            if first_advisory_reports and first_benchmark_reports:
                scope_source = "execution_only_report_not_scope_attestation"
                scope_status = "not_eligible_execution_only"
            elif first_benchmark_reports:
                scope_source = "benchmark_report_not_scope_attestation"
                scope_status = "not_eligible_benchmark"
            else:
                scope_source = "advisory_report_not_scope_attestation"
                scope_status = "not_eligible_advisory"
            first_scope = dict(
                status=scope_status,
                source=scope_source,
            )
        if final_execution_only_reports and not final_reports:
            if final_advisory_reports and final_benchmark_reports:
                scope_source = "execution_only_report_not_scope_attestation"
                scope_status = "not_eligible_execution_only"
            elif final_benchmark_reports:
                scope_source = "benchmark_report_not_scope_attestation"
                scope_status = "not_eligible_benchmark"
            else:
                scope_source = "advisory_report_not_scope_attestation"
                scope_status = "not_eligible_advisory"
            final_scope = dict(
                status=scope_status,
                source=scope_source,
            )
        failure_categories = sorted({f["category"] for f in failures_for})
        final_failure_categories = sorted({f["category"] for f in confirmed_final_failures})
        provider_attempts = [
            attempt
            for report in own
            for attempt in (
                report["route"].get("attempts") or []
                if isinstance(report.get("route"), dict) else []
            )
        ]
        provider_failures = [
            attempt for attempt in provider_attempts if attempt.get("outcome") == "failed"
        ]
        provider_categories = sorted({
            _safe_failure_category(attempt.get("failure_category"))
            for attempt in provider_failures
        })
        for category in provider_categories:
            provider_failure_categories[category] = provider_failure_categories.get(category, 0) + sum(
                _safe_failure_category(attempt.get("failure_category")) == category
                for attempt in provider_failures
            )
        skipped = any(c.get("conclusion") == "skipped" for c in final_checks)
        running = (
            any(c.get("status") in ("queued", "in_progress") for c in final_checks)
            or any(
                start.get("source") in ("workflow_progress", "timeline_start")
                and start.get("reviewer") == reviewer
                and (
                    start.get("source") == "timeline_start"
                    or start.get("active") is True
                )
                and matches_final_revision(start)
                for start in starts
            )
        )
        failed_check = any(c.get("conclusion") in ("failure", "timed_out") for c in final_checks)
        final_running_rows = [
            start for start in starts
            if start.get("reviewer") == reviewer
            and matches_final_revision(start)
            and (
                start.get("status") in ("queued", "in_progress")
                or start.get("source") in ("workflow_progress", "timeline_start")
                and (
                    start.get("source") == "timeline_start"
                    or start.get("active") is True
                )
            )
        ]
        failure_times = [
            _timestamp(failure.get("at"))
            for failure in confirmed_final_failures
            if _timestamp(failure.get("at")) is not None
        ]
        start_times = [
            _timestamp(start.get("at"))
            for start in final_running_rows
            if _timestamp(start.get("at")) is not None
        ]
        completion_times = [
            _timestamp(report.get("submitted"))
            for report in final_reports + final_execution_only_reports
            if _timestamp(report.get("submitted")) is not None
        ]
        incomplete_times = [
            _timestamp(report.get("submitted"))
            for report in final_incomplete_reports
            if _timestamp(report.get("submitted")) is not None
        ]
        status_report_times = completion_times + incomplete_times
        incomplete_is_newest = bool(final_incomplete_reports) and (
            not completion_times
            or bool(incomplete_times) and max(incomplete_times) > max(completion_times)
        )
        running_is_latest = running and (
            not failure_times
            or not start_times
            or max(start_times) >= max(failure_times)
        ) and (
            not status_report_times
            or not start_times
            or max(start_times) >= max(status_report_times)
        )
        failure_is_newest = bool(failure_times) and (
            not start_times or max(failure_times) > max(start_times)
        ) and (
            not status_report_times or max(failure_times) > max(status_report_times)
        )
        start_is_newest = bool(start_times) and (
            not failure_times or max(start_times) >= max(failure_times)
        ) and (
            not status_report_times or max(start_times) > max(status_report_times)
        )
        latest_failure_times = [
            (_timestamp(failure.get("at")), failure)
            for failure in confirmed_final_failures
            if _timestamp(failure.get("at")) is not None
        ]
        if latest_failure_times:
            latest_failure_at = max(at for at, _ in latest_failure_times)
            latest_failures = [
                failure for at, failure in latest_failure_times if at == latest_failure_at
            ]
            latest_failure_categories = {failure["category"] for failure in latest_failures}
            latest_failure_categories.update(
                failure["category"]
                for failure in confirmed_final_failures
                if _timestamp(failure.get("at")) is None
            )
        else:
            latest_failure_categories = {
                failure["category"] for failure in confirmed_final_failures
            }
        newest_failure_status = (
            "quota" if latest_failure_categories == {"quota"} else "failed"
        )
        if (
            final_reports or final_execution_only_reports or final_incomplete_reports
        ) and failure_is_newest:
            final_status = newest_failure_status
        elif (
            final_reports or final_execution_only_reports or final_incomplete_reports
        ) and start_is_newest:
            final_status = "started"
        elif final_incomplete_reports and incomplete_is_newest:
            final_status = "incomplete"
        elif final_reports:
            final_status = "completed"
        elif final_execution_only_reports:
            if final_advisory_reports and final_benchmark_reports:
                final_status = "execution_only_completed"
            elif final_benchmark_reports:
                final_status = "benchmark_completed"
            else:
                final_status = "advisory_completed"
        elif final_incomplete_reports:
            final_status = "incomplete"
        elif running_is_latest:
            final_status = "started"
        elif confirmed_final_failures:
            final_status = newest_failure_status
        elif failed_check:
            final_status = "failed"
        elif running:
            final_status = "started"
        elif reviewer == "copilot" and copilot_first_round_only_exemption(final_request_count):
            final_status = "not_expected_after_first_round"
        elif skipped:
            final_status = "suppressed"
        elif reviewer in expected and final_request_count:
            final_status = "expected_but_absent"
        else:
            final_status = "unknown"
        if final_status == "not_expected_after_first_round":
            final_scope = dict(status="not_expected", source="first_round_only_policy")
        reviewer_rows.append(dict(
            reviewer=reviewer,
            eligibility=eligibility_by_reviewer.get(reviewer, "unknown"),
            assignment=reviewer in assignment["reviewers"],
            requestCount=request_count,
            finalRequestCount=final_request_count,
            startCount=start_count,
            finalStartCount=final_start_count,
            unboundStartCount=unbound_start_count,
            completionCount=sum(
                not REV["_is_incomplete_row"](r)
                for r in own
            ),
            eligibleCompletionCount=sum(
                not r.get("executionOnly") and not REV["_is_incomplete_row"](r)
                for r in own
            ),
            advisoryCompletionCount=sum(
                bool(r.get("advisory")) and not REV["_is_incomplete_row"](r)
                for r in own
            ),
            benchmarkCompletionCount=sum(
                bool(r.get("benchmark")) and not REV["_is_incomplete_row"](r)
                for r in own
            ),
            firstRound=dict(
                head=first_head,
                baseSha=first_base_sha,
                baseRef=first_base_ref,
                revisionKnown=first_revision_known,
                status=(
                    (
                        "completed" if first_reports else
                        "execution_only_completed" if first_execution_only_reports else
                        "not_completed"
                    )
                    if first_revision_known else "unknown_revision"
                ),
                completed=bool(first_reports),
                executionCompleted=bool(first_reports or first_execution_only_reports),
                executionOnlyCompleted=bool(first_execution_only_reports),
                reviewIds=[r.get("id") for r in first_reports],
                decisions=[
                    dict(id=r.get("id"), state=r.get("state"), mode=r.get("mode"))
                    for r in (
                        first_reports
                        + first_execution_only_reports
                        + first_incomplete_reports
                    )
                ],
                incompleteReviewIds=[r.get("id") for r in first_incomplete_reports],
                incompleteBlockerReviewIds=[
                    r.get("id") for r in first_incomplete_blockers
                ],
                advisoryReviewIds=[r.get("id") for r in first_advisory_reports],
                benchmarkReviewIds=[r.get("id") for r in first_benchmark_reports],
                executionOnlyReviewIds=[r.get("id") for r in first_execution_only_reports],
                scope=first_scope,
            ),
            final=dict(
                head=head,
                status=final_status,
                completed=bool(final_reports),
                executionCompleted=bool(final_reports or final_execution_only_reports),
                executionOnlyCompleted=bool(final_execution_only_reports),
                advisoryCompleted=bool(final_advisory_reports),
                benchmarkCompleted=bool(final_benchmark_reports),
                reviewIds=[r.get("id") for r in final_reports],
                decisions=[
                    dict(id=r.get("id"), state=r.get("state"), mode=r.get("mode"))
                    for r in (
                        final_reports
                        + final_execution_only_reports
                        + final_incomplete_reports
                    )
                ],
                incompleteReviewIds=[r.get("id") for r in final_incomplete_reports],
                incompleteBlockerReviewIds=[
                    r.get("id") for r in final_incomplete_blockers
                ],
                advisoryReviewIds=[r.get("id") for r in final_advisory_reports],
                benchmarkReviewIds=[r.get("id") for r in final_benchmark_reports],
                executionOnlyReviewIds=[r.get("id") for r in final_execution_only_reports],
                scope=final_scope,
            ),
            failureCategories=failure_categories,
            finalFailureCategories=sorted({f["category"] for f in confirmed_final_failures}),
            fallbackCount=sum(r.get("trigger") == "copilot_fallback" for r in own),
            providerFallbackCount=sum(
                isinstance(r.get("route"), dict) and r["route"].get("fallback") is True
                for r in own
            ),
            providerAttempts=len(provider_attempts),
            providerRetries=len(provider_failures),
            providerFailureCategories=provider_categories,
        ))

    observed = sorted({r["reviewer"] for r in reviews})
    successful_final = sorted({
        row["reviewer"] for row in reviewer_rows if row["final"]["completed"]
    })
    pair_expected = expected if expected else []
    route_expected = assignment["reviewers"] or pair_expected
    extras = sorted(set(observed) - set(route_expected)) if route_expected else []
    assignment_mismatch = (
        sorted(set(assignment["reviewers"]) ^ set(pair_expected))
        if assignment["reviewers"] and pair_expected else []
    )
    reviewer_universe = set(observed) | set(assignment["reviewers"]) | set(pair_expected)
    secondaries = sorted(x for x in reviewer_universe if x != "copilot")
    if pair_expected and len(pair_expected) == 2 and "copilot" in pair_expected:
        expected_secondary = set(pair_expected) - {"copilot"}
        third_reviewers = sorted(set(secondaries) - expected_secondary)
        third_candidates = third_reviewers
        third_status = "known_pair"
    elif len(secondaries) > 1:
        third_reviewers = []
        third_candidates = secondaries
        third_status = "ambiguous_pair"
    else:
        third_reviewers = []
        third_candidates = []
        third_status = "no_extra_secondary_observed"
    unexplained_extras = sorted(set(extras) | set(third_candidates))

    reviewer_by_name = {row["reviewer"]: row for row in reviewer_rows}

    def pair_complete():
        return first_revision_known and len(pair_expected) >= 2 and all(
            reviewer in reviewer_by_name
            and reviewer_by_name[reviewer]["firstRound"]["completed"]
            and reviewer_by_name[reviewer]["firstRound"]["scope"]["status"] == "complete"
            for reviewer in pair_expected
        )

    eligibility_known = eligibility.get("status") == "known"
    eligible_pair = (
        len(pair_expected) == 2
        and expectation_status in ("policy", "assignment_evidence")
        and eligibility_known
        and all(eligibility_by_reviewer.get(x) == "eligible" for x in pair_expected)
    )
    ineligible_pair = (
        len(pair_expected) == 2
        and expectation_status in ("policy", "assignment_evidence")
        and eligibility_known
        and any(eligibility_by_reviewer.get(x) == "ineligible" for x in pair_expected)
    )
    denominator = int(eligible_pair)
    ineligible_pair_starts = int(ineligible_pair)
    eligibility_unknown = int(bool(pair_expected) and not denominator and not ineligible_pair_starts)
    expectation_unknown = int(not pair_expected)
    first_pair = pair_complete()
    expected_final = list(pair_expected)
    final_not_expected = False
    copilot_final_request_count = sum(
        1 for request in requests
        if request.get("reviewer") == "copilot"
        and request_matches_final_revision(request)
    )
    if (
        "copilot" in expected_final
        and copilot_first_round_only_exemption(copilot_final_request_count)
    ):
        expected_final.remove("copilot")
        final_not_expected = True
    final_pair = (
        len(expected_final) >= 2
        and all(
            reviewer in successful_final
            and reviewer in reviewer_by_name
            and reviewer_by_name[reviewer]["final"]["scope"]["status"] == "complete"
            for reviewer in expected_final
        )
    ) if final_revision_known else False
    final_denominator = denominator if expected_final == pair_expected else 0
    first_round_missing = bool(
        denominator and first_revision_known and not first_pair
    )
    final_expected_missing = bool(
        denominator
        and final_revision_known
        and expected_final
        and any(
            reviewer not in reviewer_by_name
            or not reviewer_by_name[reviewer]["final"]["completed"]
            or reviewer_by_name[reviewer]["final"]["scope"]["status"] != "complete"
            for reviewer in expected_final
        )
    )
    fallback_rows = [r for r in reviews if r.get("trigger") == "copilot_fallback"]
    corrections = snapshot.get("acceptedCorrections")
    linked_corrections, unresolved_corrections = [], []
    if isinstance(corrections, list):
        review_keys = {(r["reviewer"], r["head"], str(r.get("id"))) for r in reviews}
        for item in corrections:
            key = (item.get("reviewer"), item.get("head"), str(item.get("reviewId")))
            finding_id = _safe_ref(item.get("findingId"))
            fix_revision = _safe_ref(item.get("fixRevision"))
            if item.get("accepted") is True and key in review_keys and finding_id and fix_revision:
                linked_corrections.append(dict(
                    reviewer=item["reviewer"],
                    head=item["head"],
                    reviewId=item["reviewId"],
                    findingId=finding_id,
                    fixRevision=fix_revision,
                ))
            elif item.get("accepted") is None or item.get("accepted") is True:
                unresolved_corrections.append(dict(
                    reviewer=item.get("reviewer"),
                    head=item.get("head"),
                    reviewId=item.get("reviewId"),
                    findingId=_safe_ref(item.get("findingId")),
                    reason="unmatched_or_acceptance_unknown",
                ))
    else:
        correction_status = "not_provided"
    if isinstance(corrections, list):
        correction_status = "linked" if linked_corrections else "none_or_unmatched"

    unknowns = []
    if eligibility_unknown:
        unknowns.append("reviewer_eligibility")
    if expectation_unknown:
        unknowns.append("assignment_expectation")
    if unverified_comment_reports:
        unknowns.append("comment_report_reconciliation")
    if assignment.get("receiptConflict"):
        unknowns.append("assignment_receipt_conflict")
    if not first_revision_known:
        unknowns.append("first_round_revision")
    if any(row.get("reviewer") == "custom" and row.get("head") == head and row.get("current") is None
           for row in reviews):
        unknowns.append("custom_revision_binding")
    if any(
        (row["final"]["completed"] and row["final"]["scope"]["status"] != "complete")
        or (row["firstRound"]["completed"] and row["firstRound"]["scope"]["status"] != "complete")
        or (
            row["final"]["incompleteReviewIds"]
            and row["final"]["scope"]["status"] != "complete"
        )
        or (
            row["firstRound"]["incompleteReviewIds"]
            and row["firstRound"]["scope"]["status"] != "complete"
        )
        for row in reviewer_rows
    ):
        unknowns.append("exact_scope")
    if snapshot.get("collectionUnknowns"):
        unknowns.extend(snapshot["collectionUnknowns"])
    if malformed_collector_duplicate_count:
        unknowns.append("malformed_check_dedup_count")
    unbound_checks = snapshot.get("unboundChecks")
    if unbound_checks is None:
        unbound_checks = collected_unbound_checks
    if unbound_checks:
        unknowns.append("check_run_attribution")

    native_revision_unbound = any(
        row.get("source") == "review" and row.get("head") for row in reviews
    ) or any(row.get("head") for row in checks) or any(
        row.get("source") in ("review", "check_run") and row.get("head")
        for row in failure_rows
    ) or any(
        row.get("source") in ("timeline_start", "check_run") and row.get("head")
        for row in starts
    )
    if native_revision_unbound:
        unknowns.append("native_revision_binding_unavailable")

    head_only_evidence = dict(
        nativeReviews=[
            dict(
                reviewer=row.get("reviewer"),
                id=row.get("id"),
                head=row.get("head"),
                submitted=row.get("submitted"),
            )
            for row in reviews
            if row.get("source") == "review" and row.get("head")
        ],
        checkRuns=[
            dict(
                reviewer=row.get("reviewer"),
                id=row.get("id"),
                head=row.get("head"),
                status=row.get("status"),
                conclusion=row.get("conclusion"),
            )
            for row in checks if row.get("head")
        ],
        failures=[
            dict(
                reviewer=row.get("reviewer"),
                id=row.get("id"),
                head=row.get("head"),
                category=row.get("category"),
                source=row.get("source"),
            )
            for row in failure_rows
            if row.get("source") in ("review", "check_run") and row.get("head")
        ],
        starts=[
            dict(
                reviewer=row.get("reviewer"),
                id=row.get("id"),
                head=row.get("head"),
                source=row.get("source"),
                at=row.get("at"),
            )
            for row in starts
            if row.get("source") in ("timeline_start", "check_run") and row.get("head")
        ],
    )

    return dict(
        schemaVersion=1,
        pr=dict(repo=repo, number=number, head=head, baseSha=base_sha),
        eligibility=dict(
            state=eligibility.get("status", "unknown"),
            source=eligibility.get("source"),
            expectedReviewers=pair_expected,
            reviewerStates={name: eligibility_by_reviewer.get(name, "unknown") for name in pair_expected},
            eligiblePairDenominator=denominator,
            unknownEligibilityStarts=eligibility_unknown,
            ineligiblePairStarts=ineligible_pair_starts,
            unknownPairStarts=expectation_unknown,
        ),
        assignment=assignment,
        requests=requests,
        starts=starts,
        headOnlyEvidence=head_only_evidence,
        unboundChecks=[
                dict(
                    id=check.get("id"),
                    head=check.get("head"),
                    status=check.get("status"),
                    conclusion=check.get("conclusion"),
                    reason=check.get("attributionReason") or "unattributed",
                )
                for check in unbound_checks
            ],
            reviewers=reviewer_rows,
        routes=dict(
            assigned=assignment["reviewers"],
            expected=pair_expected,
            expectationStatus=expectation_status,
            assignmentMismatch=assignment_mismatch,
            successfulFinal=successful_final,
            missing=sorted(set(expected_final) - set(successful_final)),
            extra=extras,
            thirdReviewers=third_reviewers,
            thirdReviewerCandidates=third_candidates,
            thirdReviewerStatus=third_status,
            unexplained=unexplained_extras,
            fallbackReports=len(fallback_rows),
        ),
        coverage=dict(
            firstRound=dict(
                completePairs=int(first_pair) if denominator and first_revision_known else 0,
                denominator=denominator,
                unknownStarts=eligibility_unknown + expectation_unknown
                + (denominator if not first_revision_known else 0),
                head=first_head,
                baseSha=first_base_sha,
                baseRef=first_base_ref,
                headSource=first_head_source,
            ),
            final=dict(completePairs=int(final_pair) if final_denominator else 0, denominator=final_denominator,
                        unknownStarts=expectation_unknown
                        + (eligibility_unknown if not final_not_expected else 0)
                        + (final_denominator if not final_revision_known else 0),
                       notExpected=int(final_not_expected), head=head, expectedReviewers=expected_final),
            sameRevisionPairCompleted=final_pair,
        ),
        failures=dict(
            byCategory={category: sum(f["category"] == category for f in failure_rows)
                        for category in sorted({f["category"] for f in failure_rows})},
            failedReports=len(failure_rows),
            evidenceGaps=[
                dict(id=f.get("id"), source=f.get("source"), reason=f.get("evidenceGap"))
                for f in failure_rows if f.get("evidenceGap")
            ],
            providerAttemptsByCategory=provider_failure_categories,
        ),
        deduplication=dict(
            duplicateEvents=duplicate_events,
            duplicateReports=duplicate_reports,
            excludedTrustBoundaryReports=trust_boundary_reports,
            excludedUnverifiedCommentReports=unverified_comment_reports,
            duplicateInlineAnnotations=duplicate_annotations,
            duplicateCheckAnnotations=duplicate_check_annotations,
            crossSourceAnnotationDuplicates=cross_source_duplicates,
            duplicateChecks=duplicate_checks,
            uniqueChecks=len(checks),
            uniqueInlineAnnotations=len(annotations),
            uniqueCheckAnnotations=len(check_unique),
            uniqueReports=len(reviews),
        ),
        corrections=dict(
            status=correction_status,
            linked=linked_corrections,
            unresolved=unresolved_corrections,
        ),
        unknowns=sorted(set(unknowns)),
        incomplete=bool(unknowns or extras or third_candidates or assignment_mismatch or
                        (final_denominator and not final_pair) or
                        first_round_missing or final_expected_missing or
                        any(
                            (row["final"]["completed"] and row["final"]["scope"]["status"] != "complete")
                            or (row["firstRound"]["completed"] and row["firstRound"]["scope"]["status"] != "complete")
                            for row in reviewer_rows)),
    )


def _check_reviewer(check, review_bot=None):
    if not isinstance(check, dict):
        return None
    app_value = check.get("app")
    app = (
        app_value.get("slug")
        if isinstance(app_value, dict)
        else app_value
    )
    app = app.lower() if isinstance(app, str) else ""
    if app == "copilot-pull-request-reviewer":
        return "copilot"
    mapped = {
        "coderabbitai": "coderabbit",
        "heydeer": "heydeer",
        "sourcery-ai": "sourcery",
        "codeant-ai": "codeant",
    }
    if app in mapped:
        return mapped[app]
    if review_bot and app == review_bot.lower().removesuffix("[bot]"):
        if app in {"github-actions", "github"}:
            return None
        return "custom"
    return None


def _reviewer_check_candidate(check, review_bot=None):
    if _check_reviewer(check, review_bot) is not None:
        return True
    name = str(check.get("name") or "").lower()
    known_names = (
        "copilot-pull-request-reviewer",
        "coderabbit",
        "heydeer",
        "sourcery",
        "codeant",
    )
    return any(token in name for token in known_names)


def _check_is_pr_bound(check, repo, number, requested_head):
    if check.get("head_sha") != requested_head:
        return False
    pull_requests = check.get("pull_requests")
    if not isinstance(pull_requests, list):
        return False
    expected_parts = ["", "repos", *repo.split("/"), "pulls", str(number)]
    expected_path = "/".join(expected_parts)
    for pr in pull_requests:
        if not isinstance(pr, dict) or pr.get("number") != number:
            continue
        url = pr.get("url")
        if not isinstance(url, str):
            continue
        try:
            parsed = urllib.parse.urlparse(url)
            hostname = parsed.hostname
            port = parsed.port
        except ValueError:
            continue
        if (
            parsed.scheme != "https"
            or hostname is None
            or hostname.lower() != "api.github.com"
            or port is not None
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or parsed.path.rstrip("/").casefold() != expected_path.casefold()
        ):
            continue
        return True
    return False


def summarize(results):
    """Aggregate PR-level coverage without dropping unknown eligibility from denominators."""
    first_denominator = sum(row["coverage"]["firstRound"]["denominator"] for row in results)
    final_denominator = sum(row["coverage"]["final"]["denominator"] for row in results)
    return dict(
        prs=len(results),
        eligibleStarts=sum(row["eligibility"]["eligiblePairDenominator"] for row in results),
        unknownEligibilityStarts=sum(row["eligibility"]["unknownEligibilityStarts"] for row in results),
        ineligiblePairStarts=sum(row["eligibility"]["ineligiblePairStarts"] for row in results),
        unknownPairStarts=sum(row["eligibility"]["unknownPairStarts"] for row in results),
        firstRound=dict(
            completePairs=sum(row["coverage"]["firstRound"]["completePairs"] for row in results),
            denominator=first_denominator,
            unknownStarts=sum(row["coverage"]["firstRound"]["unknownStarts"] for row in results),
        ),
        final=dict(
            completePairs=sum(row["coverage"]["final"]["completePairs"] for row in results),
            denominator=final_denominator,
            unknownStarts=sum(row["coverage"]["final"]["unknownStarts"] for row in results),
            notExpected=sum(row["coverage"]["final"]["notExpected"] for row in results),
        ),
        sameRevisionPairCompleted=sum(bool(row["coverage"]["sameRevisionPairCompleted"]) for row in results),
        thirdReviewerCases=sum(bool(row["routes"]["thirdReviewerCandidates"]) for row in results),
        unexplainedExtraCases=sum(bool(row["routes"]["unexplained"]) for row in results),
        incomplete=sum(bool(row["incomplete"]) for row in results),
    )


def collect(repo, number, review_bot=None):
    """Collect a compact evidence bundle from GitHub using read-only `gh api` calls."""
    central = REV["resolve_review_bot"](repo, review_bot)
    verified_bot = central.get("login") if central.get("status") == "configured" else None
    evidence = REV["collect"](repo, number, verified_bot)
    pr = _json(f"repos/{repo}/pulls/{number}")
    if not isinstance(pr, dict):
        raise ValueError("GitHub returned an invalid pull request object")
    evidence_revision = (
        evidence.get("head"), evidence.get("baseSha"), evidence.get("baseRef")
    )
    pr_revision = _pr_revision_tuple(pr)
    collection_unknowns = []
    if not isinstance(evidence.get("commentEditStatuses"), dict):
        collection_unknowns.append("comment_edit_status_unavailable")
    optional = {}
    optional_complete = {}
    for name, path in (
        ("events", f"repos/{repo}/issues/{number}/events?per_page=100"),
        ("comments", f"repos/{repo}/issues/{number}/comments?per_page=100"),
        ("annotations", f"repos/{repo}/pulls/{number}/comments?per_page=100"),
    ):
        try:
            optional[name] = _pages(path)
            optional_complete[name] = True
        except (subprocess.CalledProcessError, ValueError):
            optional[name] = []
            optional_complete[name] = False
            collection_unknowns.append(f"{name}_unavailable")
    events = optional["events"]
    comments = optional["comments"]
    annotations = optional["annotations"]
    _annotate_comment_edit_statuses(
        comments, evidence.get("commentEditStatuses")
    )
    workflow_marker_starts, workflow_marker_failures = _workflow_marker_evidence(
        comments, verified_bot
    )
    heads = sorted({
        sha for sha in [
            evidence.get("head"),
            _pr_head_sha(pr),
            *(r.get("head") for r in evidence.get("evidence") or []),
            *(r.get("head") for r in evidence.get("failures") or []),
            *(r.get("head") for r in workflow_marker_starts),
            *(r.get("head") for r in workflow_marker_failures),
            *(
                event.get("head_sha")
                for event in events
                if isinstance(event, dict) and event.get("event") == "copilot_work_started"
            ),
        ]
        if isinstance(sha, str) and GIT_SHA_RE.fullmatch(sha)
    })
    checks, check_annotations = [], []
    for sha in heads:
        try:
            for item in _pages(f"repos/{repo}/commits/{sha}/check-runs?filter=all&per_page=100", key="check_runs"):
                if not isinstance(item, dict):
                    collection_unknowns.append("malformed_check_run")
                    continue
                if not _reviewer_check_candidate(item, verified_bot):
                    continue
                exact_head = item.get("head_sha") == sha
                pr_bound = _check_is_pr_bound(item, repo, number, sha)
                app_reviewer = _check_reviewer(item, verified_bot)
                reviewer = app_reviewer if exact_head and pr_bound else None
                if not exact_head:
                    attribution_reason = "returned_head_mismatch"
                elif not pr_bound:
                    attribution_reason = "pr_unbound"
                elif not app_reviewer:
                    attribution_reason = "app_untrusted"
                else:
                    attribution_reason = None
                app = item.get("app")
                output = item.get("output") if isinstance(item.get("output"), dict) else {}
                annotation_count = output.get("annotations_count", 0)
                if (
                    not isinstance(annotation_count, int)
                    or isinstance(annotation_count, bool)
                    or annotation_count < 0
                ):
                    collection_unknowns.append("malformed_check_output")
                    annotation_count = 0
                row = dict(
                    id=item.get("id"),
                    source="check_run",
                    reviewer=reviewer,
                    name=item.get("name"),
                    app=app.get("slug") if isinstance(app, dict) else app,
                    head=item.get("head_sha"),
                    status=item.get("status"),
                    conclusion=item.get("conclusion"),
                    failureCategory=(
                        category
                        if (category := _failure_text_category(
                            str(output.get("title") or "") + " " +
                            str(output.get("summary") or "")
                        )) != "unknown"
                        else None
                    ),
                    startedAt=item.get("started_at"),
                    completedAt=item.get("completed_at"),
                    annotationCount=annotation_count,
                    attributionReason=attribution_reason,
                )
                checks.append(row)
        except (subprocess.CalledProcessError, ValueError):
            collection_unknowns.append("check_runs_unavailable")
    checks, collector_duplicate_checks, unbound_check_rows = _dedupe_checks(checks)
    for check in checks:
        annotation_count = check.get("annotationCount", 0)
        if not annotation_count:
            continue
        check_id = check.get("id")
        if not isinstance(check_id, int) or isinstance(check_id, bool) or check_id < 1:
            collection_unknowns.append("malformed_check_run_id")
            continue
        try:
            fetched_annotations = _pages(
                f"repos/{repo}/check-runs/{check_id}/annotations?per_page=100"
            )
        except (subprocess.CalledProcessError, ValueError):
            collection_unknowns.append("check_annotations_unavailable")
            continue
        normalized_check_annotations = []
        malformed_annotation = False
        for annotation in fetched_annotations:
            path = annotation.get("path")
            message = annotation.get("message")
            start_line = annotation.get("start_line")
            end_line = annotation.get("end_line")
            start_column = annotation.get("start_column")
            end_column = annotation.get("end_column")
            title = annotation.get("title")
            annotation_level = annotation.get("annotation_level")
            valid_columns = (
                start_column is None and end_column is None
                or isinstance(start_column, int) and not isinstance(start_column, bool)
                and start_column > 0
                and isinstance(end_column, int) and not isinstance(end_column, bool)
                and end_column > 0
            )
            if (
                not isinstance(path, str) or not path
                or not isinstance(message, str)
                or not isinstance(start_line, int)
                or isinstance(start_line, bool)
                or start_line < 1
                or not isinstance(end_line, int)
                or isinstance(end_line, bool)
                or end_line < start_line
                or not valid_columns
                or start_line == end_line
                and start_column is not None and end_column < start_column
                or title is not None and not isinstance(title, str)
                or annotation_level is not None and not isinstance(annotation_level, str)
            ):
                malformed_annotation = True
                break
            normalized_check_annotations.append(dict(
                id=annotation.get("id"),
                reviewer=check["reviewer"],
                checkRunId=check_id,
                head=check.get("head"),
                path=path,
                line=start_line,
                startColumn=start_column,
                endLine=end_line,
                endColumn=end_column,
                title=title,
                annotationLevel=annotation_level,
                body=message,
                source="check",
            ))
        if malformed_annotation:
            collection_unknowns.append("malformed_check_annotation")
            continue
        unique_annotations, _ = _dedupe(
            normalized_check_annotations, _annotation_key
        )
        if len(unique_annotations) != annotation_count:
            collection_unknowns.append("check_annotation_count_mismatch")
            continue
        check_annotations.extend(unique_annotations)
    normalized_annotations = []
    native_evidence = [
        r for r in evidence.get("evidence") or []
        if isinstance(r, dict) and r.get("source") == "review"
    ]
    review_heads = {str(r.get("id")): r.get("head") for r in native_evidence}
    review_actors = {
        str(r.get("id")): (
            "custom" if r.get("actor") == "custom"
            else _reviewer(r.get("actor"), verified_bot)
        )
        for r in native_evidence
    }
    for item in annotations:
        rid = item.get("pull_request_review_id")
        normalized_annotations.append(dict(
            id=item.get("id"),
            reviewId=rid,
            reviewer=review_actors.get(str(rid)),
            head=review_heads.get(str(rid)),
            path=item.get("path"),
            line=item.get("line") or item.get("original_line"),
            body=item.get("body"),
        ))
    reparsed_rows = []
    reparsed_failures = []
    reparsed_evidence = None
    reparsed_revision = None
    comment_recheck_complete = False
    if optional_complete.get("comments", False):
        try:
            reparsed_evidence = REV["collect"](repo, number, verified_bot)
            reparsed_rows = _report_rows(reparsed_evidence)
            if isinstance(reparsed_evidence, dict):
                if not isinstance(reparsed_evidence.get("commentEditStatuses"), dict):
                    collection_unknowns.append("comment_edit_status_unavailable")
                reparsed_failures = [
                    row for row in reparsed_evidence.get("failures") or []
                    if isinstance(row, dict)
                ]
                reparsed_revision = (
                    reparsed_evidence.get("head"),
                    reparsed_evidence.get("baseSha"),
                    reparsed_evidence.get("baseRef"),
                )
            comment_recheck_complete = True
        except (subprocess.CalledProcessError, ValueError, KeyError, TypeError):
            collection_unknowns.append("comment_report_reparse_unavailable")
    _annotate_comment_edit_statuses(
        comments,
        evidence.get("commentEditStatuses"),
        (
            reparsed_evidence.get("commentEditStatuses")
            if comment_recheck_complete and isinstance(reparsed_evidence, dict)
            else None
        ),
    )
    workflow_marker_starts, workflow_marker_failures = _workflow_marker_evidence(
        comments, verified_bot
    )
    verified_comment_ids, unverified_comment_ids, trust_boundary_comment_ids = (
        _verified_comment_report_ids(
            evidence.get("evidence") or [],
            comments,
            optional_complete.get("comments", False) and comment_recheck_complete,
            reparsed_rows,
            review_bot=verified_bot,
            invalid_rows=[
                item
                for source_evidence in (evidence, reparsed_evidence)
                if isinstance(source_evidence, dict)
                for item in source_evidence.get("invalid") or []
                if isinstance(item, dict)
            ],
            current_head=(
                reparsed_evidence.get("head")
                if isinstance(reparsed_evidence, dict)
                else _pr_head_sha(pr)
            ),
        )
    )
    if unverified_comment_ids:
        collection_unknowns.append("comment_report_reconciliation_incomplete")
    if any(
        isinstance(comment, dict)
        and comment.get("id") is not None
        and str(comment.get("id")) in unverified_comment_ids
        and isinstance(comment.get("user"), dict)
        and isinstance(comment["user"].get("login"), str)
        and verified_bot is not None
        and comment["user"]["login"].lower() == verified_bot.lower()
        and not (
            isinstance(comment.get("body"), str)
            and (
                comment["body"].replace("\r\n", "\n").startswith(
                    "<h3>Code Review Summary</h3>"
                )
                or META_RE.search(comment["body"]) is not None
            )
        )
        and not (
            isinstance(comment.get("body"), str)
            and (
                ASSIGNMENT_RE.match(comment["body"]) is not None
                or DISPATCH_RE.match(comment["body"]) is not None
            )
        )
        and (
            isinstance(comment.get("_commentLastEditedAt"), str)
            and bool(comment["_commentLastEditedAt"])
            or isinstance(comment.get("created_at"), str)
            and isinstance(comment.get("updated_at"), str)
            and comment["created_at"] != comment["updated_at"]
        )
        for comment in comments
    ):
        collection_unknowns.append("invalid_publisher_comment_evidence")
    if any(
        isinstance(item, dict)
        for source_evidence in (evidence, reparsed_evidence)
        if isinstance(source_evidence, dict)
        for item in source_evidence.get("invalid") or []
    ):
        collection_unknowns.append("invalid_publisher_comment_evidence")
    raw_reviews = []
    native_recheck_complete = False
    try:
        raw_reviews = _pages(f"repos/{repo}/pulls/{number}/reviews?per_page=100")
        native_recheck_complete = True
    except (subprocess.CalledProcessError, ValueError):
        collection_unknowns.append("native_review_reconciliation_unavailable")
    raw_review_groups = {}
    for row in raw_reviews:
        if isinstance(row, dict) and row.get("id") is not None:
            raw_review_groups.setdefault(str(row["id"]), []).append(row)
    raw_reviews_by_id = {
        review_id: (
            rows[0]
            if len({_platform_review_signature(row) for row in rows}) == 1
            else None
        )
        for review_id, rows in raw_review_groups.items()
    }
    retained_evidence = [
        row for row in evidence.get("evidence") or []
        if row.get("source") != "review"
    ]
    native_review_gap = False
    native_observation_groups = {}
    first_native_rows = [
        row for row in evidence.get("evidence") or []
        if isinstance(row, dict) and row.get("source") == "review"
    ]
    reparsed_native_rows = [
        row for row in reparsed_rows
        if isinstance(row, dict) and row.get("source") == "review"
    ] if comment_recheck_complete else []
    for is_first, rows in ((True, first_native_rows), (False, reparsed_native_rows)):
        for row in rows:
            review_id = row.get("id")
            if review_id is None:
                native_review_gap = True
                continue
            entry = native_observation_groups.setdefault(
                str(review_id), dict(rows=[], first=False)
            )
            entry["rows"].append(row)
            entry["first"] = entry["first"] or is_first

    def native_observation_signature(row):
        return (
            row.get("actor"),
            row.get("head"),
            str(row.get("state") or "").upper(),
            row.get("submitted"),
        )

    def matching_final_native_review(row):
        raw = raw_reviews_by_id.get(str(row.get("id")))
        user = (
            raw.get("user")
            if isinstance(raw, dict) and isinstance(raw.get("user"), dict)
            else {}
        )
        raw_state = str(raw.get("state") or "").upper() if isinstance(raw, dict) else ""
        matches = (
            native_recheck_complete
            and isinstance(raw, dict)
            and user.get("type") == "Bot"
            and user.get("login") == row.get("actor")
            and raw.get("commit_id") == row.get("head")
            and raw_state == str(row.get("state") or "").upper()
            and raw_state not in ("PENDING", "DISMISSED")
            and not REV["_matches_inline_wrapper"](raw)
        )
        if matches and row.get("actor") == "copilot-pull-request-reviewer[bot]":
            matches = not REV["UNABLE"].match(str(raw.get("body") or "").strip())
        return matches

    for review_id, observation in native_observation_groups.items():
        rows = observation["rows"]
        if len({native_observation_signature(row) for row in rows}) != 1:
            native_review_gap = True
            continue
        row = rows[0]
        if not matching_final_native_review(row):
            native_review_gap = True
            continue
        if observation["first"]:
            retained_evidence.append(row)
        else:
            retained_evidence.append(dict(row, current=None))
            native_review_gap = True

    def final_raw_native_row(review_id, raw):
        user = raw.get("user") if isinstance(raw.get("user"), dict) else {}
        state = str(raw.get("state") or "").upper()
        login = user.get("login")
        if (
            user.get("type") != "Bot"
            or not isinstance(login, str)
            or state in ("PENDING", "DISMISSED")
            or REV["_matches_inline_wrapper"](raw)
            or login == "copilot-pull-request-reviewer[bot]"
            and REV["UNABLE"].match(str(raw.get("body") or "").strip())
        ):
            return None
        return dict(
            source="review",
            actor=login,
            head=raw.get("commit_id"),
            id=raw.get("id", review_id),
            submitted=raw.get("submitted_at"),
            state=state,
            current=None,
        )

    for review_id, raw in raw_reviews_by_id.items():
        if review_id in native_observation_groups or not isinstance(raw, dict):
            continue
        row = final_raw_native_row(review_id, raw)
        if row is not None:
            retained_evidence.append(row)
            native_review_gap = True
    evidence["evidence"] = retained_evidence
    if native_review_gap:
        collection_unknowns.append("native_review_reconciliation_incomplete")

    final_raw_failures = []
    for review_id, raw in raw_reviews_by_id.items():
        if not isinstance(raw, dict):
            continue
        user = raw.get("user") if isinstance(raw.get("user"), dict) else {}
        body = str(raw.get("body") or "").strip()
        if (
            user.get("type") == "Bot"
            and user.get("login") == "copilot-pull-request-reviewer[bot]"
            and str(raw.get("state") or "").upper() == "COMMENTED"
            and REV["UNABLE"].match(body)
        ):
            final_raw_failures.append(dict(
                id=raw.get("id", review_id),
                actor=user.get("login"),
                head=raw.get("commit_id"),
                submitted=raw.get("submitted_at"),
                kind="unable_to_review",
            ))

    failure_groups = {}
    for item in (evidence.get("failures") or []) + reparsed_failures + final_raw_failures:
        if not isinstance(item, dict):
            continue
        review_id = item.get("id")
        key = str(review_id) if review_id is not None else (
            item.get("actor"), item.get("head"), item.get("submitted"), item.get("kind")
        )
        failure_groups.setdefault(key, []).append(item)

    failure_map = {}
    for key, observations in failure_groups.items():
        identity_signatures = {
            (
                item.get("actor"), item.get("head"), item.get("submitted"),
                item.get("kind"),
            )
            for item in observations
        }
        categories = {
            json.dumps(
                value, sort_keys=True, separators=(",", ":"), default=str
            )
            for observation in observations
            for value in (
                observation.get("category"),
                observation.get("failure_category"),
            )
            if value is not None
        }
        item = next(
            (
                observation for observation in reversed(observations)
                if observation.get("category") is not None
                or observation.get("failure_category") is not None
            ),
            observations[-1],
        )
        actor = item.get("actor")
        row = dict(
            id=item.get("id"),
            actor=actor,
            head=item.get("head"),
            category=_failure_category(item),
            source="review",
            at=item.get("submitted"),
        )
        if len(identity_signatures) != 1 or len(categories) > 1:
            row["evidenceGap"] = "native_failure_observation_conflict"
            collection_unknowns.append("native_failure_observation_conflict")
            failure_map[key] = row
            continue
        review_id = item.get("id")
        raw = raw_reviews_by_id.get(str(review_id)) if review_id is not None else None
        user = raw.get("user") if isinstance(raw, dict) and isinstance(raw.get("user"), dict) else {}
        raw_state = str(raw.get("state") or "").upper() if isinstance(raw, dict) else ""
        raw_body = str(raw.get("body") or "") if isinstance(raw, dict) else ""
        failure_still_matches = (
            item.get("kind") != "unable_to_review"
            or REV["UNABLE"].match(raw_body.strip()) is not None
        )
        if (
            native_recheck_complete
            and isinstance(raw, dict)
            and user.get("type") == "Bot"
            and user.get("login") == actor
            and raw.get("commit_id") == item.get("head")
            and raw_state == "COMMENTED"
            and failure_still_matches
        ):
            body_category = _failure_text_category(raw_body)
            explicit_category = item.get("category") or item.get("failure_category")
            explicit_is_specific = (
                isinstance(explicit_category, str)
                and explicit_category in SAFE_FAILURE_CATEGORIES
                and explicit_category not in ("failure", "unknown")
            )
            if body_category != "unknown" and not explicit_is_specific:
                row["category"] = body_category
        else:
            row["evidenceGap"] = (
                "native_review_not_reconfirmed"
                if native_recheck_complete
                else "native_review_reconciliation_unavailable"
            )
        failure_map[key] = row
    normalized_failures = list(failure_map.values())
    fetched_paths = None
    scope_paths_by_head = {}
    current_head = _pr_head_sha(pr)
    current_base = _pr_base(pr).get("sha")
    current_base_ref = _pr_base(pr).get("ref")
    full_report_revisions = sorted({
        (item.get("head"), item.get("baseSha"), item.get("base"))
        for item in evidence.get("evidence") or []
        if item.get("source") == "comment" and item.get("mode") == "full"
        and isinstance(item.get("head"), str) and GIT_SHA_RE.fullmatch(item["head"])
        and isinstance(item.get("baseSha"), str) and GIT_SHA_RE.fullmatch(item["baseSha"])
        and isinstance(item.get("base"), str) and item["base"]
    })
    for report_head, report_base, report_base_ref in full_report_revisions:
        if (
            report_head == current_head
            and report_base == current_base
            and report_base_ref == current_base_ref
        ):
            continue
        try:
            comparison = _compare_scope_paths(repo, report_base, report_head)
            if comparison is not None:
                scope_paths_by_head[
                    f"{report_head}@{report_base}@{report_base_ref}"
                ] = comparison["paths"]
            else:
                collection_unknowns.append(f"scope_paths_incomplete:{report_head[:12]}")
        except (subprocess.CalledProcessError, ValueError):
            collection_unknowns.append(f"scope_paths_unavailable:{report_head[:12]}")
    final_pr = pr
    final_snapshot_complete = True
    current_scope_paths_complete = False
    try:
        final_pr = _json(f"repos/{repo}/pulls/{number}")
        if not isinstance(final_pr, dict):
            raise ValueError("GitHub returned an invalid final pull request object")
    except (subprocess.CalledProcessError, ValueError):
        final_pr = {}
        final_snapshot_complete = False
        collection_unknowns.append("final_revision_snapshot_unavailable")
    final_revision = _pr_revision_tuple(final_pr)
    revision_stable = (
        final_snapshot_complete
        and pr_revision is not None
        and final_revision is not None
        and evidence_revision == pr_revision == final_revision
        and (
            not comment_recheck_complete
            or reparsed_revision is not None
            and reparsed_revision == evidence_revision
        )
    )
    if not revision_stable:
        collection_unknowns.append("revision_snapshot_drift")
        for row in evidence.get("evidence") or []:
            row["current"] = None
        current_head, current_base = (final_revision or (None, None, None))[:2]
        fetched_paths = None
    elif current_head and current_base and current_base_ref \
            and isinstance(pr.get("changed_files"), int) \
            and not isinstance(pr.get("changed_files"), bool) \
            and isinstance(final_pr.get("changed_files"), int) \
            and not isinstance(final_pr.get("changed_files"), bool):
        try:
            comparison = _compare_scope_paths(repo, current_base, current_head)
        except (subprocess.CalledProcessError, ValueError):
            comparison = None
        if (
            comparison is not None
            and len(comparison["files"]) == pr["changed_files"]
            and pr["changed_files"] == final_pr["changed_files"]
        ):
            fetched_paths = comparison["paths"]
            current_scope_paths_complete = True
            scope_paths_by_head[current_head] = fetched_paths
            scope_paths_by_head[
                f"{current_head}@{current_base}@{current_base_ref}"
            ] = fetched_paths
        else:
            fetched_paths = None
            collection_unknowns.append("current_scope_paths_incomplete")
    else:
        fetched_paths = None
        collection_unknowns.append("current_scope_paths_incomplete")
    labels = [
        label for label in final_pr.get("labels", [])
        if isinstance(label, dict) and isinstance(label.get("name"), str)
        and label["name"].startswith("reviewer:")
    ]
    final_base_repo = _pr_base(final_pr).get("repo")
    initial_base_repo = _pr_base(pr).get("repo")
    repo_data = final_base_repo if isinstance(final_base_repo, dict) else initial_base_repo
    repo_id = repo_data.get("id") if isinstance(repo_data, dict) else None
    observed_report_revisions = set(
        _comment_report_revision_observations(comments, verified_bot)
    )
    for source_evidence in (evidence, reparsed_evidence):
        if not isinstance(source_evidence, dict):
            continue
        for observation in source_evidence.get("reportRevisionTuples") or []:
            if isinstance(observation, dict):
                revision = (
                    observation.get("head"),
                    observation.get("baseSha"),
                    observation.get("baseRef"),
                )
            elif isinstance(observation, (list, tuple)) and len(observation) == 3:
                revision = tuple(observation)
            else:
                continue
            if all(isinstance(value, str) and value for value in revision):
                observed_report_revisions.add(revision)
    for report in (evidence.get("evidence") or []) + reparsed_rows:
        if not isinstance(report, dict) or report.get("source") != "comment":
            continue
        report_revision = (
            report.get("head"), report.get("baseSha"), report.get("base"),
        )
        if all(isinstance(value, str) and value for value in report_revision):
            observed_report_revisions.add(report_revision)
        route = report.get("route") if isinstance(report.get("route"), dict) else {}
        binding = route.get("revisionBinding")
        if isinstance(binding, dict):
            route_revision = (
                binding.get("headSha"), binding.get("baseSha"), binding.get("baseRef"),
            )
            if all(isinstance(value, str) and value for value in route_revision):
                observed_report_revisions.add(route_revision)
    snapshot = dict(
        repo=repo,
        repoId=repo_id,
        number=number,
        head=_pr_head_sha(final_pr),
        baseSha=_pr_base(final_pr).get("sha"),
        baseRef=_pr_base(final_pr).get("ref"),
        labels=[item["name"] for item in labels],
        requestedReviewers=[item.get("login") for item in final_pr.get("requested_reviewers") or []],
        events=events,
        comments=comments,
        verifiedCommentReportIds=sorted(verified_comment_ids),
        unverifiedCommentReportIds=sorted(unverified_comment_ids),
        trustBoundaryCommentIds=sorted(trust_boundary_comment_ids),
        timelineComplete=optional_complete.get("events") is True,
        annotations=normalized_annotations,
        observedRevisionTuples=[
            dict(head=observed[0], baseSha=observed[1], baseRef=observed[2])
            for observed in sorted({
                item for item in (
                    evidence_revision, pr_revision, reparsed_revision, final_revision
                )
                if item is not None
                and all(isinstance(value, str) and value for value in item)
            } | {
                item for item in observed_report_revisions
                if all(isinstance(value, str) and value for value in item)
            })
        ],
        failures=normalized_failures,
        checkAnnotations=check_annotations,
        checks=checks,
        collectorDuplicateChecks=collector_duplicate_checks,
        unboundChecks=unbound_check_rows,
        changedPaths=fetched_paths,
        changedPathsComplete=current_scope_paths_complete,
        scopePathsByHead=scope_paths_by_head,
        evidence=evidence,
        reviewBot=verified_bot,
        policy=dict(
            eligibility=dict(
                status="unknown",
                source="no revision-time effective policy snapshot",
                reviewers={},
            ),
            copilotReviewOnPush=None,
        ),
        collectionUnknowns=sorted(set(collection_unknowns)),
    )
    result = analyze(snapshot)
    result["centralReviewer"] = central
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo")
    parser.add_argument("numbers", type=int, nargs="+")
    parser.add_argument("--review-bot", help="Verified hosted review bot login (optional)")
    args = parser.parse_args()
    if not re.fullmatch(r"mv2sa/[a-zA-Z0-9_.-]+", args.repo) or args.repo.endswith(("/.", "/..")):
        parser.error("Expected mv2sa/repository")
    if any(number < 1 for number in args.numbers) or len(args.numbers) != len(set(args.numbers)):
        parser.error("PR number must be positive")
    results = [collect(args.repo, number, args.review_bot) for number in args.numbers]
    output = results[0] if len(results) == 1 else dict(reports=results, summary=summarize(results))
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
