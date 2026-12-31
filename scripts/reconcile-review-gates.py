#!/usr/bin/env python3
"""Reconcile required, advisory, and disabled review modes (item 1.4).

Read-only reconciliation combining the intended policy catalog, repository
inventory, drift reporter, and at-merge review evidence. Replays historical
discrepancies from sanitized bundles, declares an observation window, and
reports whether zero unexplained discrepancies make stricter enforcement
eligible for consideration. Never mutates settings, policy, approvals, or alerts.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any


def _load_sibling(module_name: str, filename: str):
    script_path = Path(__file__).resolve().parent / filename
    spec = importlib.util.spec_from_file_location(module_name, script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load sibling module {filename}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


RP = _load_sibling("_mv2sa_resolve_policy_for_reconcile", "resolve-policy.py")
DR = RP.DR
INV = DR.INV
REV = _load_sibling("_mv2sa_review_evidence_for_reconcile", "review-evidence.py")

SCHEMA_VERSION = 1
GATE_CONTEXT = "mv2sa/review-gate"
PROVENANCE_CONTEXT = "mv2sa/pr-provenance"
TRUSTED_CREATOR = "github-actions[bot]"
STATUS_STATES = frozenset({"success", "failure", "pending", "error"})
ADVISORY_PROVENANCE_MODES = frozenset({"advisory", "advisory_required_check"})
ADVISORY_MARKER = "Advisory (would fail):"
REQUIRED_MODE_FIELDS = ("review_gate_mode", "provenance_mode")
REVIEW_STATE_LABELS = frozenset({"review:approved", "review:needed", "review:needs-changes"})
TRADEOFF_LABELS = frozenset({"human:tradeoff-review", "human:tradeoff-approved"})
POSITIVE_BLOCKERS = ("review:needed", "review:needs-changes", "human:tradeoff-review", "needs:issue")
NEGATIVE_BLOCKER_RE = re.compile(r"\bmissing\s+([a-z]+:[A-Za-z0-9_.-]{1,80})\b")
CONFLICT_LABELS_RE = re.compile(r"conflicting\s+(?:review|trade-off)\s+labels\s+\(([^)]*)\)")
REVIEW_LABEL_RE = re.compile(r"^(?:review|human):[A-Za-z0-9_.-]{1,80}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
MAX_STATUS_HISTORY = 10000
MAX_LABEL_EVENTS = 10000
MODE_FIELDS = (
    ("review_gate_mode", ("reviewers", "review_gate", "effective_mode"), "gate",
     "reviewers.review_gate.effective_mode"),
    ("provenance_mode", ("reviewers", "provenance", "effective_mode"), "provenance",
     "reviewers.provenance.effective_mode"),
    ("per_repo_review_mode", ("reviewers", "per_repo_review", "mode"), "per_repo",
     "reviewers.per_repo_review.mode"),
    ("copilot_enabled", ("reviewers", "copilot", "enabled"), "copilot",
     "reviewers.copilot.enabled"),
    ("central_review_policy_eligible", ("reviewers", "central_review", "policy_eligible"),
     "central", "reviewers.central_review.policy_eligible"),
)


class InputError(ValueError):
    """Raised when reconciliation input fails strict validation."""


def _read_json(path: str, label: str) -> Any:
    raw_text = DR._read_input_text(path)
    try:
        return DR._decode_json_no_duplicates(raw_text, label=label)
    except DR.DuplicateKeyError as exc:
        raise InputError(f"{label} contains a duplicate JSON key") from exc


def _str(value: Any, field: str, max_len: int = 200) -> str:
    if (not isinstance(value, str) or not value or len(value) > max_len
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)):
        raise InputError(f"{field} must be a non-empty printable string")
    return value


def _pos_int(value: Any, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise InputError(f"{field} must be a positive integer")
    return value


def _parse_ts(value: Any, field: str) -> datetime:
    if (not isinstance(value, str) or not value or len(value) > 64
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)):
        raise InputError(f"{field} must be an ISO-8601 UTC timestamp")
    raw = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise InputError(f"{field} must be an ISO-8601 UTC timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise InputError(f"{field} must be an ISO-8601 UTC timestamp in UTC")
    return parsed.astimezone(timezone.utc)


def _fmt_ts(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _norm_ts(value: Any, field: str) -> str:
    return _fmt_ts(_parse_ts(value, field))


def _str_list(raw: Any, field: str, max_len: int = 160) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise InputError(f"{field} must be a list of strings")
    return sorted({_str(item, field, max_len) for item in raw})


def _status_view(raw: Any, field: str, nullable: bool) -> dict[str, Any] | None:
    if raw is None and nullable:
        return None
    if not isinstance(raw, dict):
        raise InputError(f"{field} must be an object or null")
    state = raw.get("state")
    if not isinstance(state, str) or state.lower() not in STATUS_STATES:
        raise InputError(f"{field}.state has an unsupported status value")
    if raw.get("at") is None:
        raise InputError(f"{field}.at is required for a present status")
    out: dict[str, Any] = {
        "state": state.lower(), "at": _norm_ts(raw.get("at"), f"{field}.at"), "description": None,
        "witness_finalized": None, "superseded_by_other_pr": None,
    }
    if raw.get("description") is not None:
        out["description"] = _str(raw.get("description"), f"{field}.description", 1000)
    for raw_key, out_key in (("witnessFinalized", "witness_finalized"),
                             ("supersededByOtherPr", "superseded_by_other_pr")):
        if raw_key in raw and raw[raw_key] is not None:
            if not isinstance(raw[raw_key], bool):
                raise InputError(f"{field}.{raw_key} must be a boolean or null")
            out[out_key] = raw[raw_key]
    return out


def _optional_id(raw: dict[str, Any], field: str) -> int | None:
    if "id" not in raw or raw["id"] is None:
        return None
    value = raw["id"]
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise InputError(f"{field} must be a positive integer or null")
    return value


def _require_unique_same_second_ids(rows: list[dict[str, Any]], field: str, keys: tuple[str, ...]) -> None:
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for row in rows:
        groups.setdefault(tuple(row[key] for key in keys), []).append(row)
    for group in groups.values():
        if len(group) > 1:
            ids = [row["id"] for row in group]
            if any(item is None for item in ids) or len(set(ids)) != len(ids):
                raise InputError(f"{field} has ambiguous same-second entries without unique ids")


def _status_history(raw: Any) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_STATUS_HISTORY:
        raise InputError("status_history must be a bounded list of status observations")
    out = []
    for index, item in enumerate(raw):
        field = f"status_history[{index}]"
        if not isinstance(item, dict):
            raise InputError(f"{field} must be an object")
        state = item.get("state")
        if not isinstance(state, str) or state.lower() not in STATUS_STATES:
            raise InputError(f"{field}.state has an unsupported status value")
        creator = item.get("creator")
        if not isinstance(creator, dict):
            raise InputError(f"{field}.creator must be an object")
        description = item.get("description")
        out.append({
            "id": _optional_id(item, f"{field}.id"),
            "context": _str(item.get("context"), f"{field}.context", 120),
            "state": state.lower(),
            "description": "" if description is None else _str(description, f"{field}.description", 1000),
            "created_at": _norm_ts(item.get("created_at"), f"{field}.created_at"),
            "creator": {"login": _str(creator.get("login"), f"{field}.creator.login", 120)},
        })
    _require_unique_same_second_ids(out, "status_history", ("context", "created_at"))
    return out


def _label_events(raw: Any) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_LABEL_EVENTS:
        raise InputError("label_events must be a bounded list of label observations")
    out = []
    for index, item in enumerate(raw):
        field = f"label_events[{index}]"
        if not isinstance(item, dict):
            raise InputError(f"{field} must be an object")
        if item.get("event") not in ("labeled", "unlabeled"):
            raise InputError(f"{field}.event must be labeled or unlabeled")
        label = item.get("label")
        name = label.get("name") if isinstance(label, dict) else label
        out.append({
            "id": _optional_id(item, f"{field}.id"),
            "event": item.get("event"),
            "label": {"name": _str(name, f"{field}.label", 120)},
            "created_at": _norm_ts(item.get("created_at"), f"{field}.created_at"),
        })
    _require_unique_same_second_ids(out, "label_events", ("created_at",))
    return out


def _reconstruction(raw: Any, head: str, merged_at: str, merged_dt: datetime) -> dict[str, Any]:
    if not isinstance(raw, dict) or raw.get("merged") is not True:
        raise InputError("reconstruction.merged must be true for merged PR evidence")
    if raw.get("finalHead") is not None:
        if raw["finalHead"] != head:
            raise InputError("reconstruction.finalHead does not match the enclosing PR head")
    if raw.get("mergedAt") is not None:
        if _norm_ts(raw["mergedAt"], "reconstruction.mergedAt") != merged_at:
            raise InputError("reconstruction.mergedAt does not match the enclosing PR mergedAt")
    at = raw.get("atMerge")
    if not isinstance(at, dict):
        raise InputError("reconstruction.atMerge must be an object")
    approved = at.get("approvedOnFinal")
    if approved is not None and not isinstance(approved, bool):
        raise InputError("reconstruction.atMerge.approvedOnFinal must be a boolean or null")
    gate = _status_view(at.get("gate"), "reconstruction.atMerge.gate", True)
    provenance = _status_view(at.get("provenance"), "reconstruction.atMerge.provenance", True)
    for name, status in (("gate", gate), ("provenance", provenance)):
        if status is not None and _parse_ts(status["at"], f"reconstruction.atMerge.{name}.at") > merged_dt:
            raise InputError(f"reconstruction.atMerge.{name}.at is later than mergedAt")
    return {
        "merged": True,
        "atMerge": {
            "labels": _str_list(at.get("labels"), "reconstruction.atMerge.labels", 120),
            "gate": gate, "provenance": provenance, "approvedOnFinal": approved,
        },
        "missing": _str_list(raw.get("missing"), "reconstruction.missing"),
        "absentGates": _str_list(raw.get("absentGates"), "reconstruction.absentGates"),
        "changedSinceMerge": _str_list(raw.get("changedSinceMerge"), "reconstruction.changedSinceMerge"),
    }


def _evidence_entry(raw: Any, index: int) -> dict[str, Any]:
    field = f"prs[{index}]"
    if not isinstance(raw, dict):
        raise InputError(f"{field} must be an object")
    repo = _str(raw.get("repo"), f"{field}.repo", 140)
    if not INV.REPO_SLUG_RE.fullmatch(repo) or repo.endswith(("/.", "/..")) or "/.." in repo:
        raise InputError(f"{field}.repo has an invalid repository slug format")
    head = raw.get("head")
    if not isinstance(head, str) or not SHA_RE.fullmatch(head):
        raise InputError(f"{field}.head must be a 40-character lowercase commit SHA")
    if raw.get("merged") is not True:
        raise InputError(f"{field}.merged must be true")
    merged_at = _norm_ts(raw.get("mergedAt"), f"{field}.mergedAt")
    merged_dt = _parse_ts(merged_at, f"{field}.mergedAt")
    recon = _reconstruction(raw.get("reconstruction"), head, merged_at, merged_dt)
    labels_events = _label_events(raw.get("label_events"))
    label_history_complete = raw.get("label_history_complete", False)
    if not isinstance(label_history_complete, bool):
        raise InputError(f"{field}.label_history_complete must be a boolean")
    issue_events = [ev for ev in labels_events if ev["label"]["name"] == "needs:issue"]
    labels = list(recon["atMerge"]["labels"])
    issue_known = label_history_complete or bool(issue_events) or "needs:issue" in labels
    if issue_events:
        present = False
        for event in sorted(issue_events, key=lambda ev: (
            ev["created_at"], ev["id"] if ev["id"] is not None else 0, ev["event"])):
            if _parse_ts(event["created_at"], "label_events.created_at") <= merged_dt:
                present = event["event"] == "labeled"
        labels = [name for name in labels if name != "needs:issue"]
        if present:
            labels.append("needs:issue")
        recon["atMerge"]["labels"] = sorted(labels)
        issue_known = True
    return {
        "repo": repo,
        "number": _pos_int(raw.get("number"), f"{field}.number"),
        "head": head,
        "merged": True,
        "mergedAt": merged_at,
        "reconstruction": recon,
        "status_history": _status_history(raw.get("status_history")),
        "label_events": labels_events,
        "needs_issue_state_known": issue_known,
        "label_history_complete": label_history_complete,
    }


def _validate_bundle(raw: Any) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    if not isinstance(raw, dict) or set(raw) - {"schema_version", "prs", "window_complete"}:
        raise InputError("evidence bundle must be an object with only schema_version, prs, window_complete")
    version = raw.get("schema_version")
    if not isinstance(version, int) or isinstance(version, bool) or version != SCHEMA_VERSION:
        raise InputError(f"evidence bundle schema_version must be {SCHEMA_VERSION}")
    prs = raw.get("prs")
    if not isinstance(prs, list) or not prs:
        raise InputError("evidence bundle prs must be a non-empty list")
    attestation = None
    raw_attestation = raw.get("window_complete")
    if raw_attestation is not None:
        if not isinstance(raw_attestation, dict) or set(raw_attestation) != {"start", "end", "repositories"}:
            raise InputError(
                "evidence bundle window_complete must be null or an object with start, end, repositories"
            )
        start = _parse_ts(raw_attestation.get("start"), "window_complete.start")
        end = _parse_ts(raw_attestation.get("end"), "window_complete.end")
        if start >= end:
            raise InputError("window_complete.start must be earlier than window_complete.end")
        raw_repos = raw_attestation.get("repositories")
        if not isinstance(raw_repos, list) or not raw_repos:
            raise InputError("window_complete.repositories must be a non-empty list")
        repos = set()
        for item in raw_repos:
            slug = _str(item, "window_complete.repositories", 140)
            if not INV.REPO_SLUG_RE.fullmatch(slug) or slug.endswith(("/.", "/..")) or "/.." in slug:
                raise InputError("window_complete.repositories contains an invalid repository slug")
            key = slug.lower()
            if key in repos:
                raise InputError("window_complete.repositories contains a duplicate repository")
            repos.add(key)
        attestation = {"start": _fmt_ts(start), "end": _fmt_ts(end), "repositories": sorted(repos)}
    entries, seen = [], set()
    for index, item in enumerate(prs):
        entry = _evidence_entry(item, index)
        key = (entry["repo"].lower(), entry["number"])
        if key in seen:
            raise InputError("evidence bundle contains a duplicate pull request entry")
        seen.add(key)
        entries.append(entry)
    return entries, attestation


def _tracked_label(name: str) -> bool:
    return name == "needs:issue" or bool(REVIEW_LABEL_RE.fullmatch(name))


def _live_collect_entry(repo: str, number: int, review_bot: str | None) -> dict[str, Any]:
    try:
        evidence = REV.collect(repo, number, review_bot)
        if evidence.get("merged") is not True:
            raise InputError("requested live pull request is not merged")
        evidence["mergeBaseSha"] = REV._merge_base_sha(
            repo, evidence.get("mergeCommit"), evidence["head"],
            pr_commits=evidence.get("commits"), pr_base_sha=evidence.get("baseSha"))
        url = f"repos/{repo}"
        statuses = REV.pages(f"{url}/commits/{evidence['head']}/statuses?per_page=100")
        events = REV.pages(f"{url}/issues/{number}/events?per_page=100")
        reconstruction = REV.reconstruct(evidence, statuses, events)
    except InputError:
        raise
    except (subprocess.CalledProcessError, OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        raise RuntimeError("live evidence collection failed during read-only GitHub API requests") from exc

    at = reconstruction.get("atMerge") or {}
    def slim_status(status: Any) -> dict[str, Any] | None:
        if not isinstance(status, dict):
            return None
        out = {"state": status.get("state"), "at": status.get("at"),
               "description": status.get("description")}
        if "witnessFinalized" in status:
            out["witnessFinalized"] = status.get("witnessFinalized")
        if "supersededByOtherPr" in status:
            out["supersededByOtherPr"] = status.get("supersededByOtherPr")
        return out
    history = []
    for status in statuses:
        if not isinstance(status, dict) or status.get("context") not in (GATE_CONTEXT, PROVENANCE_CONTEXT):
            continue
        creator = status.get("creator")
        login = creator.get("login") if isinstance(creator, dict) else None
        if isinstance(login, str) and login:
            history.append({
                "id": status.get("id"), "context": status.get("context"), "state": status.get("state"),
                "description": status.get("description") or "", "created_at": status.get("created_at"),
                "creator": {"login": login},
            })
    labels = []
    needs_issue_events = []
    for event in events:
        if not isinstance(event, dict) or event.get("event") not in ("labeled", "unlabeled"):
            continue
        label = event.get("label")
        name = label.get("name") if isinstance(label, dict) else None
        if isinstance(name, str) and _tracked_label(name):
            labels.append({"id": event.get("id"), "event": event.get("event"),
                           "label": {"name": name}, "created_at": event.get("created_at")})
            if name == "needs:issue":
                needs_issue_events.append((event.get("created_at"), event.get("id"), event.get("event")))
    at_labels = list(at.get("labels") or [])
    merged_at_text = evidence.get("mergedAt")
    if isinstance(merged_at_text, str):
        try:
            merged_dt = _parse_ts(merged_at_text, "mergedAt")
        except InputError:
            merged_dt = None
        if merged_dt is not None:
            present = False
            for created, event_id, kind in sorted(
                needs_issue_events, key=lambda item: (str(item[0]), item[1] or 0, str(item[2]))
            ):
                try:
                    event_dt = _parse_ts(created, "label_events.created_at")
                except InputError:
                    continue
                if event_dt <= merged_dt:
                    present = kind == "labeled"
            if present:
                at_labels.append("needs:issue")
    raw_entry = {
        "repo": repo, "number": number, "head": evidence.get("head"), "merged": evidence.get("merged"),
        "mergedAt": merged_at_text,
        "reconstruction": {
            "merged": reconstruction.get("merged"),
            "atMerge": {
                "labels": at_labels, "gate": slim_status(at.get("gate")),
                "provenance": slim_status(at.get("provenance")),
                "approvedOnFinal": at.get("approvedOnFinal"),
            },
            "missing": reconstruction.get("missing"), "absentGates": reconstruction.get("absentGates"),
            "changedSinceMerge": reconstruction.get("changedSinceMerge"),
        },
        "status_history": history, "label_events": labels,
        "label_history_complete": True,
    }
    return _evidence_entry(raw_entry, 0)


def _list_live_prs(repo: str, start: datetime, end: datetime) -> list[int]:
    try:
        items = REV.pages(f"repos/{repo}/pulls?state=closed&per_page=100")
    except (subprocess.CalledProcessError, OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        raise RuntimeError("live PR listing failed during read-only GitHub API requests") from exc
    matched = []
    for item in items:
        if not isinstance(item, dict):
            raise RuntimeError("live PR listing returned a malformed row")
        number = item.get("number")
        if not isinstance(number, int) or isinstance(number, bool) or number < 1:
            raise RuntimeError("live PR listing returned a malformed PR number")
        if "merged_at" not in item:
            raise RuntimeError("live PR listing row is missing merged_at")
        merged_at = item["merged_at"]
        if merged_at is None:
            continue
        if not isinstance(merged_at, str):
            raise RuntimeError("live PR listing returned a malformed merge timestamp")
        try:
            when = _parse_ts(merged_at, "merged_at")
        except InputError:
            raise RuntimeError("live PR listing returned a malformed merge timestamp") from None
        if start <= when <= end:
            matched.append((when, number))
    matched.sort()
    return [number for _, number in matched]


def _policy_value(policy: dict[str, Any], path: tuple[str, ...]) -> Any:
    node: Any = policy
    for key in path:
        if not isinstance(node, dict) or key not in node:
            return None
        node = node[key]
    return node


def _observed_mode(record: dict[str, Any] | None, key: str) -> Any:
    if not isinstance(record, dict):
        return None
    reviewers = record.get("reviewers") if isinstance(record.get("reviewers"), dict) else {}
    if key == "gate":
        section = reviewers.get("review_gate")
        return section.get("effective_mode") if isinstance(section, dict) else None
    if key == "provenance":
        section = record.get("provenance")
        return section.get("effective_mode") if isinstance(section, dict) else None
    if key == "per_repo":
        section = reviewers.get("per_repo_review")
        return section.get("mode") if isinstance(section, dict) else None
    if key == "copilot":
        copilot = record.get("copilot")
        rule = copilot.get("ruleset_rule") if isinstance(copilot, dict) else None
        return rule.get("enabled") if isinstance(rule, dict) and rule.get("status") == "known" else None
    if key == "central":
        section = reviewers.get("central_review")
        return section.get("policy_eligible") if isinstance(section, dict) else None
    return None


def _mode_disp(scope: str, field: str, status: str, details: dict[str, Any]) -> dict[str, Any]:
    return {
        "scope": scope, "source": "mode_reconciliation",
        "code": "reviewer_mode_drift" if status == "drift" else "reviewer_mode_indeterminate",
        "explained": False, "explanation_code": None, "details": {"field": field, **details},
    }


def _reconcile_modes(policy, inventory, drift_report, requested_lower):
    by_lower = {record["repo"].lower(): record for record in inventory["repositories"]}
    drift_by_lower = {item["repo"].lower(): item for item in drift_report["repositories"]}
    results, discrepancies = [], []
    for slug in sorted(policy["repositories"]):
        if requested_lower is not None and slug not in requested_lower:
            continue
        repo_policy = policy["repositories"][slug]
        record = by_lower.get(slug)
        display = record["repo"] if record else slug
        entry = drift_by_lower.get(slug)
        fields, repo_disps, status = {}, [], "reconciled"
        if record is None:
            status = "missing_from_inventory"
            for name, path, _, field_path in MODE_FIELDS:
                intended = _policy_value(repo_policy, path)
                if intended is None:
                    if name not in REQUIRED_MODE_FIELDS:
                        continue
                    fields[name] = {"intended": None, "observed": None,
                                    "status": "indeterminate", "reason": "intended_mode_undeclared"}
                    repo_disps.append(_mode_disp(display, field_path, "indeterminate",
                                                 {"reason": "intended_mode_undeclared"}))
                else:
                    fields[name] = {"intended": intended, "observed": None,
                                    "status": "indeterminate", "reason": "missing_from_inventory"}
            repo_disps.append(_mode_disp(display, "repository", "indeterminate",
                                         {"reason": "missing_from_inventory"}))
        else:
            drifts = [x for x in (entry["drift"] if entry else []) if x.get("area") == "reviewers"]
            unknowns = [x for x in (entry["indeterminate"] if entry else []) if x.get("area") == "reviewers"]
            drift_fields = {x["field"]: x for x in drifts}
            unknown_fields = {x["field"]: x for x in unknowns}
            undeclared = False
            for name, path, obs_key, field_path in MODE_FIELDS:
                intended = _policy_value(repo_policy, path)
                observed = _observed_mode(record, obs_key)
                if intended is None:
                    if name not in REQUIRED_MODE_FIELDS:
                        continue
                    fields[name] = {"intended": None, "observed": observed,
                                    "status": "indeterminate", "reason": "intended_mode_undeclared"}
                    repo_disps.append(_mode_disp(display, field_path, "indeterminate",
                                                 {"reason": "intended_mode_undeclared"}))
                    undeclared = True
                    continue
                if field_path in drift_fields:
                    item = drift_fields[field_path]
                    fields[name] = {"intended": item.get("expected"), "observed": item.get("actual"),
                                    "status": "drift"}
                elif field_path in unknown_fields:
                    item = unknown_fields[field_path]
                    fields[name] = {"intended": intended, "observed": observed, "status": "indeterminate",
                                    "reason": item.get("reason", "unknown_observation")}
                else:
                    fields[name] = {"intended": intended, "observed": observed, "status": "reconciled"}
            for item in drifts:
                repo_disps.append(_mode_disp(display, item["field"], "drift",
                                             {"expected": item.get("expected"), "actual": item.get("actual")}))
            for item in unknowns:
                repo_disps.append(_mode_disp(display, item["field"], "indeterminate",
                                             {"reason": item.get("reason", "unknown_observation")}))
            status = "drift" if drifts else ("indeterminate" if (unknowns or undeclared) else "reconciled")
        approvals = {"intended": _policy_value(repo_policy, ("protection", "required_approving_review_count")),
                     "observed": None}
        if record is not None:
            rules = record.get("branch_rules")
            effective = rules.get("effective_rules") if isinstance(rules, dict) else None
            if isinstance(effective, dict):
                approvals["observed"] = effective.get("required_approving_review_count")
        results.append({"repo": display, "status": status, "fields": fields,
                        "required_approving_review_count": approvals, "discrepancies": repo_disps})
        discrepancies.extend(repo_disps)
    return results, discrepancies


def _disp(scope, code, explained, explanation, details, source="at_merge"):
    return {"scope": scope, "source": source, "code": code, "explained": explained,
            "explanation_code": explanation, "details": details}


def _status_bound_to_pr(description: str, number: int) -> bool:
    prefix = f"#{number}"
    text = description or ""
    return text.startswith(prefix + "@") or text.startswith(prefix + " | ")


def _trusted_statuses(entry: dict[str, Any], merged_at: datetime) -> list[dict[str, Any]]:
    rows = []
    for item in entry["status_history"]:
        if item["creator"]["login"] != TRUSTED_CREATOR:
            continue
        if item["context"] not in (GATE_CONTEXT, PROVENANCE_CONTEXT):
            continue
        if not _status_bound_to_pr(item["description"], entry["number"]):
            continue
        when = _parse_ts(item["created_at"], "status_history.created_at")
        if when <= merged_at:
            rows.append({"at": when, "id": item["id"], "context": item["context"],
                         "state": item["state"], "description": item["description"]})
    rows.sort(key=lambda row: (
        row["at"], row["id"] if row["id"] is not None else 0,
        row["context"], row["state"], row["description"]))
    return rows


def _status_order_key(row: dict[str, Any]) -> tuple[datetime, int]:
    return (row["at"], row["id"] if row["id"] is not None else 0)


def _would_fail(description: str) -> bool:
    return ADVISORY_MARKER in (description or "")


def _label_events_after(entry, merged_at, gate_at):
    if gate_at is None:
        return []
    events = []
    for item in entry["label_events"]:
        name = item["label"]["name"]
        if not _tracked_label(name):
            continue
        when = _parse_ts(item["created_at"], "label_events.created_at")
        if gate_at < when <= merged_at:
            events.append({"at": when, "id": item["id"], "event": item["event"], "label": name})
    events.sort(key=lambda event: (
        event["at"], event["id"] if event["id"] is not None else 0,
        event["label"], event["event"]))
    return events


def _gate_label_conditions(
    labels: set[str], gate: dict[str, Any], needs_issue_known: bool
) -> list[tuple[str, str]]:
    conditions: list[tuple[str, str]] = []
    description = gate.get("description") or ""
    if gate["state"] in ("success", "failure"):
        def add(kind: str, token: str) -> None:
            pair = (kind, token)
            if pair not in conditions:
                conditions.append(pair)
        if "unverified review:approved" in description and "review:approved" not in labels:
            add("asserted_label_absent", "review:approved")
        if "unverified human:tradeoff-approved" in description and "human:tradeoff-approved" not in labels:
            add("asserted_label_absent", "human:tradeoff-approved")
        if " (trade-off approved)" in description and "human:tradeoff-approved" not in labels:
            add("asserted_label_absent", "human:tradeoff-approved")
        for raw_labels in CONFLICT_LABELS_RE.findall(description):
            for token in (part.strip() for part in raw_labels.split(",")):
                if token and _tracked_label(token) and token not in labels:
                    add("asserted_label_absent", token)
    if gate["state"] == "failure":
        if "Code approved; blocked by:" in description and "review:approved" not in labels:
            conditions.append(("asserted_code_approved_missing_approval", "review:approved"))
        for token in POSITIVE_BLOCKERS:
            if token == "needs:issue" and not needs_issue_known:
                continue
            pattern = rf"(?<![A-Za-z0-9_.-]){re.escape(token)}(?![A-Za-z0-9_.-])"
            if re.search(pattern, description) and token not in labels:
                pair = ("asserted_blocker_absent", token)
                if pair not in conditions:
                    conditions.append(pair)
        for token in NEGATIVE_BLOCKER_RE.findall(description):
            if token in labels:
                pair = ("asserted_missing_present", token)
                if pair not in conditions:
                    conditions.append(pair)
    elif gate["state"] == "success":
        if "review:approved" not in labels:
            conditions.append(("missing_required_approval", "review:approved"))
        for token in sorted(labels & {"review:needed", "review:needs-changes", "human:tradeoff-review"}):
            conditions.append(("blocker_present_on_success", token))
    return conditions


def _mismatch_relevant_events(
    conditions: list[tuple[str, str]], events: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    if not conditions or not events:
        return []
    covered: set[int] = set()
    relevant: list[dict[str, Any]] = []
    for event in events:
        covered_here = set()
        for index, (kind, token) in enumerate(conditions):
            if (kind == "asserted_blocker_absent" and event["event"] == "unlabeled"
                    and event["label"] == token):
                covered_here.add(index)
            elif (kind == "asserted_missing_present" and event["event"] == "labeled"
                  and event["label"] == token):
                covered_here.add(index)
            elif (kind == "blocker_present_on_success" and event["event"] == "labeled"
                  and event["label"] == token):
                covered_here.add(index)
            elif (kind in ("missing_required_approval", "asserted_code_approved_missing_approval")
                  and event["event"] == "unlabeled" and event["label"] == "review:approved"):
                covered_here.add(index)
            elif (kind == "asserted_label_absent" and event["event"] == "unlabeled"
                  and event["label"] == token):
                covered_here.add(index)
        if covered_here:
            covered |= covered_here
            relevant.append(event)
    return relevant if len(covered) == len(conditions) else []


def _evaluate_pr(entry, repo_result, in_window):
    repo, number = entry["repo"], entry["number"]
    scope = f"{repo}#{number}"
    merged_at = _parse_ts(entry["mergedAt"], "mergedAt")
    recon = entry["reconstruction"]
    at = recon["atMerge"]
    labels = set(at["labels"])
    gate, prov = at["gate"], at["provenance"]
    fields = repo_result["fields"]
    gate_mode = fields.get("review_gate_mode", {}).get("intended")
    prov_mode = fields.get("provenance_mode", {}).get("intended")
    disps: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []

    gate_state = gate["state"] if gate else None
    if gate_mode is None:
        disps.append(_disp(scope, "review_gate_mode_undeclared", False, None,
                           {"observed_state": gate_state}))
    elif gate is None:
        if gate_mode != "disabled":
            disps.append(_disp(scope, "review_gate_status_missing_at_merge", False, None, {
                "intended_mode": gate_mode,
                "absent_gates": [x for x in recon["absentGates"] if "review_gate" in x],
                "missing": [x for x in recon["missing"] if "review_gate" in x]}))
    elif gate_state != "success":
        if gate_mode == "advisory":
            disps.append(_disp(scope, "review_gate_not_success_at_merge", True,
                               "advisory_review_gate_allows_nonblocking_merge",
                               {"state": gate_state, "intended_mode": gate_mode}))
        elif gate_mode == "disabled":
            disps.append(_disp(scope, "review_gate_status_present_in_disabled_mode", False, None,
                               {"state": gate_state, "intended_mode": gate_mode}))
        else:
            disps.append(_disp(scope, "review_gate_not_success_at_merge", False, None,
                               {"state": gate_state, "intended_mode": gate_mode}))
    elif gate_mode == "disabled":
        disps.append(_disp(scope, "review_gate_status_present_in_disabled_mode", False, None,
                           {"state": gate_state, "intended_mode": gate_mode}))

    review_states = sorted(labels & REVIEW_STATE_LABELS)
    tradeoff_states = sorted(labels & TRADEOFF_LABELS)
    label_conflict = len(review_states) > 1 or len(tradeoff_states) > 1
    if label_conflict:
        disps.append(_disp(scope, "conflicting_review_state_labels_at_merge", False, None,
                           {"labels": sorted(set(review_states + tradeoff_states))}))
    if gate is not None and gate_state in ("success", "failure"):
        conditions = _gate_label_conditions(
            labels, gate, entry.get("needs_issue_state_known", "needs:issue" in labels))
        if conditions:
            gate_at = _parse_ts(gate["at"], "gate.at")
            relevant = _mismatch_relevant_events(
                conditions, _label_events_after(entry, merged_at, gate_at))
            if relevant:
                disps.append(_disp(scope, "review_label_gate_mismatch", True,
                                   "gate_status_predates_review_label_change", {
                                       "gate_state": gate_state,
                                       "gate_at": _fmt_ts(gate_at),
                                       "labels": sorted({ev["label"] for ev in relevant}),
                                       "latest_label_event_at": _fmt_ts(relevant[-1]["at"]),
                                       "conditions": [f"{kind}:{token}" for kind, token in conditions]}))
            else:
                disps.append(_disp(scope, "review_label_gate_mismatch", False, None, {
                    "gate_state": gate_state, "labels": sorted(labels),
                    "conditions": [f"{kind}:{token}" for kind, token in conditions]}))

    prov_state = prov["state"] if prov else None
    if prov_mode is None:
        disps.append(_disp(scope, "provenance_mode_undeclared", False, None,
                           {"observed_state": prov_state}))
    elif prov is None:
        if prov_mode != "disabled":
            disps.append(_disp(scope, "provenance_status_missing_at_merge", False, None, {
                "intended_mode": prov_mode,
                "absent_gates": [x for x in recon["absentGates"] if "provenance" in x],
                "missing": [x for x in recon["missing"] if "provenance" in x]}))
    else:
        would_fail = prov_state == "success" and _would_fail(prov.get("description") or "")
        if prov_mode == "disabled":
            disps.append(_disp(scope, "provenance_status_present_in_disabled_mode", False, None,
                               {"state": prov_state, "intended_mode": prov_mode}))
        else:
            if prov_state == "success" and (
                prov.get("witness_finalized") is not True
                or "provenance_witness_unfinalized" in recon["missing"]
            ):
                disps.append(_disp(scope, "provenance_witness_unfinalized", False, None, {
                    "witness_finalized": prov.get("witness_finalized"),
                    "superseded_by_other_pr": prov.get("superseded_by_other_pr"),
                    "missing_gap": "provenance_witness_unfinalized" in recon["missing"]}))
            if prov_state != "success":
                if prov_mode == "advisory":
                    disps.append(_disp(scope, "provenance_not_success_at_merge", True,
                                       "advisory_provenance_allows_nonblocking_merge",
                                       {"state": prov_state, "intended_mode": prov_mode}))
                else:
                    disps.append(_disp(scope, "provenance_not_success_at_merge", False, None,
                                       {"state": prov_state, "intended_mode": prov_mode}))
            elif would_fail:
                disps.append(_disp(scope, "provenance_advisory_would_fail_at_merge", False, None,
                                   {"state": prov_state, "intended_mode": prov_mode}))

    statuses = _trusted_statuses(entry, merged_at)
    seen = set()
    for status in statuses:
        if status["state"] != "success" or not _would_fail(status["description"]):
            continue
        key = (status["context"], status["at"].isoformat(), status["description"])
        if key in seen:
            continue
        seen.add(key)
        context_mode = prov_mode if status["context"] == PROVENANCE_CONTEXT else gate_mode
        advisory_ok = (context_mode in ADVISORY_PROVENANCE_MODES
                       if status["context"] == PROVENANCE_CONTEXT else context_mode == "advisory")
        superseded = next((later["at"] for later in statuses
                           if later["context"] == status["context"]
                           and _status_order_key(later) > _status_order_key(status)
                           and later["state"] == "success" and not _would_fail(later["description"])), None)
        details = {"context": status["context"], "at": _fmt_ts(status["at"]),
                   "intended_mode": context_mode}
        if superseded is not None:
            details["superseded_at"] = _fmt_ts(superseded)
        disps.append(_disp(scope, "advisory_would_fail_status", bool(advisory_ok and superseded),
                           "superseded_by_clean_status_before_merge" if advisory_ok and superseded else None,
                           details, source="pre_merge_status"))

    if recon["changedSinceMerge"]:
        observations.append({"code": "post_merge_state_changed",
                             "explanation_code": "at_merge_state_excludes_post_merge_changes",
                             "details": {"changed": recon["changedSinceMerge"]}})
    approvals = repo_result.get("required_approving_review_count") or {}
    if at["approvedOnFinal"] is False:
        zero = approvals.get("intended") == 0 and approvals.get("observed") == 0
        observations.append({
            "code": "no_verified_decision_approval_at_merge",
            "explanation_code": ("zero_required_approving_reviews" if zero
                                 else "decision_approval_separate_from_gate_labels"),
            "details": {"intended_required_approving_review_count": approvals.get("intended"),
                        "observed_required_approving_review_count": approvals.get("observed"),
                        "intended_review_gate_mode": gate_mode}})

    unexplained = sum(1 for d in disps if not d["explained"])
    status = "unexplained" if unexplained else ("explained" if disps else "clean")
    result = {
        "repo": repo, "number": number, "head": entry["head"], "merged_at": entry["mergedAt"],
        "in_window": in_window, "status": status, "discrepancies": disps, "observations": observations,
        "review_gate_mode": {"intended": gate_mode, "observed": fields.get("review_gate_mode", {}).get("observed")},
        "provenance_mode": {"intended": prov_mode, "observed": fields.get("provenance_mode", {}).get("observed")},
        "at_merge": {
            "labels": sorted(labels),
            "gate": None if gate is None else {"state": gate["state"], "at": gate["at"]},
            "provenance": None if prov is None else {"state": prov["state"], "at": prov["at"]},
            "approved_on_final": at["approvedOnFinal"],
        },
    }
    return result, disps


def evaluate_reconciliation(
    policy, inventory, entries, *, evidence_source, requested_repos=None,
    window_start=None, window_end=None, window_attestation=None, evaluated_at=None,
    collection_started_at=None,
):
    policy = DR.validate_policy(policy)
    inventory = DR.validate_inventory(inventory)
    evaluated_at = evaluated_at or datetime.now(timezone.utc)
    drift_report = DR.evaluate_drift(inventory, policy, evaluated_at=_fmt_ts(evaluated_at))
    requested_lower = {repo.lower() for repo in requested_repos} if requested_repos else None
    if requested_lower:
        if any(repo not in policy["repositories"] for repo in requested_lower):
            raise InputError("requested repository is not enrolled in policy")
    repo_results, mode_disps = _reconcile_modes(policy, inventory, drift_report, requested_lower)
    repo_by_lower = {item["repo"].lower(): item for item in repo_results}
    if requested_lower and set(repo_by_lower) != requested_lower:
        raise InputError("requested repository scope could not be evaluated")

    selected = []
    for entry in entries:
        key = entry["repo"].lower()
        if requested_lower is not None and key not in requested_lower:
            raise InputError("evidence entry is outside requested repository scope")
        if key not in repo_by_lower:
            raise InputError("evidence repository is not enrolled in the evaluated policy")
        selected.append(entry)
    selected.sort(key=lambda e: (_parse_ts(e["mergedAt"], "mergedAt"), e["repo"].lower(), e["number"]))
    declared = window_start is not None and window_end is not None
    pr_results, all_disps = [], list(mode_disps)
    for entry in selected:
        merged = _parse_ts(entry["mergedAt"], "mergedAt")
        in_window = bool(declared and window_start <= merged <= window_end)
        result, disps = _evaluate_pr(entry, repo_by_lower[entry["repo"].lower()], in_window)
        pr_results.append(result)
        all_disps.extend(disps)

    inside = [p for p in pr_results if p["in_window"]]
    scope_lowers = sorted(requested_lower) if requested_repos else sorted(policy["repositories"])
    scope_repos = [repo_by_lower[s]["repo"] for s in scope_lowers if s in repo_by_lower]
    scope_mode_disps = [d for d in mode_disps if d["scope"].lower() in set(scope_lowers)]
    mode_unexplained_scope = sum(1 for d in scope_mode_disps if not d["explained"])

    completeness = []
    if declared:
        if window_end > evaluated_at:
            completeness.append("window_end_in_future")
        if collection_started_at is not None and window_end > collection_started_at:
            completeness.append("window_end_after_collection_start")
        if evidence_source == "offline_bundle":
            if not isinstance(window_attestation, dict):
                completeness.append("offline_window_completeness_not_attested")
            else:
                try:
                    att_start = _parse_ts(window_attestation.get("start"), "window_complete.start")
                    att_end = _parse_ts(window_attestation.get("end"), "window_complete.end")
                    raw_repos = window_attestation.get("repositories")
                    if not isinstance(raw_repos, list) or not raw_repos:
                        raise InputError("window_complete.repositories must be a non-empty list")
                    att_repos = {_str(repo, "window_complete.repositories", 140).lower()
                                 for repo in raw_repos}
                except (InputError, TypeError):
                    completeness.append("offline_window_completeness_not_attested")
                else:
                    if not (att_start <= window_start and att_end >= window_end):
                        completeness.append("offline_window_not_covered_by_attestation")
                    if not set(scope_lowers).issubset(att_repos):
                        completeness.append("offline_window_repositories_not_covered")
        if not inside:
            completeness.append("no_prs_in_window")
    complete = bool(declared and not completeness)
    win_unexplained = sum(1 for p in inside for d in p["discrepancies"] if not d["explained"])
    win_explained = sum(1 for p in inside for d in p["discrepancies"] if d["explained"])
    blockers = []
    if not declared:
        blockers.append("observation_window_undeclared")
    else:
        if any(reason in completeness for reason in (
            "window_end_in_future", "window_end_after_collection_start")):
            blockers.append("observation_window_not_closed")
        if "offline_window_completeness_not_attested" in completeness:
            blockers.append("observation_window_completeness_unattested")
        if "offline_window_not_covered_by_attestation" in completeness:
            blockers.append("observation_window_attestation_not_covered")
        if "offline_window_repositories_not_covered" in completeness:
            blockers.append("observation_window_repositories_not_covered")
        if "no_prs_in_window" in completeness:
            blockers.append("no_prs_in_window")
    unreconciled = [repo_by_lower[s]["repo"] for s in scope_lowers
                    if s in repo_by_lower and repo_by_lower[s]["status"] != "reconciled"]
    if unreconciled or mode_unexplained_scope:
        blockers.append("mode_reconciliation_not_clean")
    if win_unexplained:
        blockers.append("unexplained_discrepancies_in_window")
    total_unexplained = sum(1 for d in all_disps if not d["explained"])
    total_explained = len(all_disps) - total_unexplained
    eligible = bool(declared and complete and not blockers)
    summary = {
        "repositories_evaluated": len(repo_results),
        "repositories_reconciled": sum(1 for r in repo_results if r["status"] == "reconciled"),
        "mode_discrepancies": len(mode_disps),
        "mode_discrepancies_unexplained": sum(1 for d in mode_disps if not d["explained"]),
        "prs_evaluated": len(pr_results),
        "prs_in_window": len(inside),
        "prs_with_unexplained_discrepancies": sum(1 for p in pr_results if p["status"] == "unexplained"),
        "discrepancies_total": len(all_disps),
        "discrepancies_explained": total_explained,
        "discrepancies_unexplained": total_unexplained,
        "window_explained_discrepancies": win_explained,
        "window_unexplained_discrepancies": win_unexplained + mode_unexplained_scope,
        "outside_window_unexplained_discrepancies": max(
            0, total_unexplained - win_unexplained - mode_unexplained_scope),
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": _fmt_ts(evaluated_at),
        "policy_id": policy.get("policy_id") or "unnamed",
        "policy_digest": DR.policy_digest(policy),
        "inventory_generated_at": inventory.get("generated_at"),
        "inventory_scope": inventory.get("scope"),
        "evidence_source": evidence_source,
        "summary": summary,
        "repositories": repo_results,
        "pull_requests": pr_results,
        "discrepancies": all_disps,
        "observations": [{"scope": f"{p['repo']}#{p['number']}", **obs}
                         for p in pr_results for obs in p["observations"]],
        "drift_context": {
            "status": drift_report["status"], "summary": drift_report["summary"],
            "note": "Existing non-reviewer drift is reported by report-drift.py and never mutated here.",
        },
        "observation_window": {
            "declared": declared,
            "start": _fmt_ts(window_start) if window_start else None,
            "end": _fmt_ts(window_end) if window_end else None,
            "evidence_scope": evidence_source,
            "complete": complete,
            "completeness_reasons": completeness,
            "repositories": scope_repos,
            "prs_in_window": [f"{p['repo']}#{p['number']}" for p in inside],
            "prs_outside_window_count": len(pr_results) - len(inside),
            "unreconciled_repositories": unreconciled,
            "explained_discrepancies_in_window": win_explained,
            "unexplained_discrepancies_in_window": win_unexplained,
            "unexplained_mode_discrepancies_in_scope": mode_unexplained_scope,
        },
        "stricter_enforcement": {
            "eligible_to_consider_stricter_enforcement": eligible,
            "blocking_reasons": sorted(set(blockers)),
            "policy_or_settings_changed": False,
            "note": ("Eligibility is a prerequisite for considering stricter enforcement only; "
                     "changing policy, settings, checks, or approvals requires separate authorization."),
        },
    }


def _val(value: Any) -> str:
    rendered = json.dumps(value, sort_keys=True, ensure_ascii=True)
    return rendered if len(rendered) <= 240 else rendered[:237] + "..."


def format_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# Review Mode Reconciliation", "",
        f"- **Policy:** `{report['policy_id']}` (`{report['policy_digest']}`) | "
        f"**Inventory generated:** `{report['inventory_generated_at']}` (`{report['inventory_scope']}`) | "
        f"**Evidence source:** `{report['evidence_source']}`",
        f"- **Repositories:** {summary['repositories_evaluated']} evaluated, "
        f"{summary['repositories_reconciled']} reconciled; **PRs:** {summary['prs_evaluated']} evaluated "
        f"({summary['prs_in_window']} in declared window); **Discrepancies:** "
        f"{summary['discrepancies_explained']} explained, {summary['discrepancies_unexplained']} unexplained",
        "", "## Repository mode reconciliation", "",
        "| Repository | Status | Gate intended/observed | Provenance intended/observed | Per-repo intended/observed | Copilot intended/observed | Central intended/observed |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    def pair(fields, name):
        data = fields.get(name)
        if not data:
            return "n/a"
        mark = "" if data["status"] == "reconciled" else f" ({data['status']})"
        return f"`{data['intended']}`/`{data['observed']}`{mark}"
    for item in report["repositories"]:
        fields = item["fields"]
        lines.append("| `" + item["repo"] + "` | " + item["status"] + " | " +
                     " | ".join(pair(fields, name) for name in (
                         "review_gate_mode", "provenance_mode", "per_repo_review_mode",
                         "copilot_enabled", "central_review_policy_eligible")) + " |")
    drift = report["drift_context"]
    lines += ["", f"Drift context (reused from `report-drift.py`, not mutated): status `{drift['status']}`, "
              f"counts `{_val(drift['summary']['drift_counts_by_area'])}`.", "", "## Pull request evidence", ""]
    if report["pull_requests"]:
        lines += ["| PR | Merged at | Window | Status | Discrepancies explained/unexplained |",
                  "| --- | --- | --- | --- | --- |"]
        for p in report["pull_requests"]:
            explained = sum(1 for d in p["discrepancies"] if d["explained"])
            lines.append(f"| `{p['repo']}#{p['number']}` | `{p['merged_at']}` | "
                         f"{'in' if p['in_window'] else 'out'} | {p['status']} | "
                         f"{explained}/{len(p['discrepancies']) - explained} |")
        lines += ["", "### Discrepancy accounting", ""]
        for p in report["pull_requests"]:
            lines.append(f"#### `{p['repo']}#{p['number']}`")
            if not p["discrepancies"]:
                lines.append("- No discrepancies detected.")
            for d in p["discrepancies"]:
                state = "explained" if d["explained"] else "unexplained"
                via = f" via `{d['explanation_code']}`" if d.get("explanation_code") else ""
                lines.append(f"- **{state}** `{d['code']}`{via} ({d['source']}): `{_val(d['details'])}`")
            for obs in p["observations"]:
                lines.append(f"- Observation `{obs['code']}` via `{obs['explanation_code']}`: "
                             f"`{_val(obs['details'])}`")
            lines.append("")
    else:
        lines += ["No pull request evidence supplied.", ""]
    mode_disps = [d for d in report["discrepancies"] if d["source"] == "mode_reconciliation"]
    if mode_disps:
        lines += ["## Repository mode discrepancies", ""]
        for d in mode_disps:
            lines.append(f"- `{d['scope']}` `{d['code']}`: `{_val(d['details'])}`")
        lines.append("")
    window, stricter = report["observation_window"], report["stricter_enforcement"]
    lines += ["## Observation window", ""]
    if window["declared"]:
        lines.append(f"- Declared interval: `{window['start']}` to `{window['end']}` "
                     f"(complete={window['complete']}; scope={window['evidence_scope']})")
        lines.append(f"- Repositories: {', '.join(f'`{r}`' for r in window['repositories']) or 'none'}; "
                     f"PRs in window: {len(window['prs_in_window'])} "
                     f"({', '.join(f'`{pr}`' for pr in window['prs_in_window']) or 'none'}); "
                     f"PRs outside window: {window['prs_outside_window_count']}")
        lines.append(f"- In window: explained={window['explained_discrepancies_in_window']}, "
                     f"unexplained={window['unexplained_discrepancies_in_window']}; "
                     f"mode unexplained in scope={window['unexplained_mode_discrepancies_in_scope']}")
        if window["completeness_reasons"]:
            lines.append("- Completeness reasons: " + ", ".join(f"`{r}`" for r in window["completeness_reasons"]))
        if window["unreconciled_repositories"]:
            lines.append("- Unreconciled repositories: " + ", ".join(f"`{r}`" for r in window["unreconciled_repositories"]))
    else:
        lines.append("- No observation window declared.")
    lines.append(f"- **Consider stricter enforcement:** `{str(stricter['eligible_to_consider_stricter_enforcement']).lower()}`")
    if stricter["blocking_reasons"]:
        lines.append("- Blocking reasons: " + ", ".join(f"`{r}`" for r in stricter["blocking_reasons"]))
    lines.append(f"- {stricter['note']}")
    return "\n".join(lines).rstrip() + "\n"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--catalog", help="Path to the intended policy catalog JSON")
    source.add_argument("--policy", help="Path to materialized schema_version 1 policy JSON")
    parser.add_argument("--inventory", required=True, help="Path to inventory-rules.py JSON output")
    parser.add_argument("--repo", action="append", default=[], help="Repository slug scope (repeatable)")
    parser.add_argument("--evidence", default=None, help="Offline evidence/replay bundle JSON; omit for live read-only collection")
    parser.add_argument("--pr", action="append", type=int, default=[], help="Live PR number (repeatable; one --repo, no window)")
    parser.add_argument("--window-start", default=None, help="Declared observation window start (UTC ISO)")
    parser.add_argument("--window-end", default=None, help="Declared observation window end (UTC ISO)")
    parser.add_argument("--review-bot", default=None, help="Optional central review bot login for live collection")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--fail-on-unexplained", action="store_true",
                        help="Return 1 when any discrepancy is unexplained (default: 0)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if bool(args.window_start) != bool(args.window_end):
        parser.error("--window-start and --window-end must be provided together")
    for slug in args.repo:
        if not INV.REPO_SLUG_RE.fullmatch(slug) or slug.endswith(("/.", "/..")) or "/.." in slug:
            parser.error("Invalid --repo value: expected <owner>/<repo>")
    if args.pr:
        if args.evidence:
            parser.error("--pr is only valid for live collection without --evidence")
        if len(args.repo) != 1:
            parser.error("--pr requires exactly one --repo")
        if any(n < 1 for n in args.pr):
            parser.error("--pr values must be positive")
        if args.window_start or args.window_end:
            parser.error("--pr cannot be combined with --window-start/--window-end")
    elif not args.evidence and not (args.window_start and args.window_end):
        parser.error("live collection requires --pr or both --window-start and --window-end")
    if not args.evidence and not args.repo:
        parser.error("live collection requires at least one --repo")
    if args.review_bot is not None and not DR.LOGIN_RE.fullmatch(args.review_bot):
        parser.error("Invalid --review-bot value")
    try:
        start = _parse_ts(args.window_start, "--window-start") if args.window_start else None
        end = _parse_ts(args.window_end, "--window-end") if args.window_end else None
        if start is not None and start >= end:
            raise InputError("--window-start must be earlier than --window-end")
        if args.catalog:
            policy = RP.materialize_catalog(_read_json(args.catalog, "catalog"))
        else:
            policy = DR.validate_policy(_read_json(args.policy, "policy"))
        inventory = DR.validate_inventory(_read_json(args.inventory, "inventory"))
        requested = sorted({slug.lower(): slug for slug in args.repo}.values()) if args.repo else None
        if requested:
            for slug in requested:
                if slug.lower() not in policy["repositories"]:
                    raise InputError("requested repository is not enrolled in policy")
        attested = None
        collection_started = None
        if args.evidence:
            entries, attested = _validate_bundle(_read_json(args.evidence, "evidence"))
            source = "offline_bundle"
        else:
            source, entries = "live_collection", []
            collection_started = datetime.now(timezone.utc)
            if args.pr:
                seen = set()
                for number in args.pr:
                    if number not in seen:
                        seen.add(number)
                        entries.append(_live_collect_entry(requested[0], number, args.review_bot))
            else:
                for repo in requested or []:
                    for number in _list_live_prs(repo, start, end):
                        entries.append(_live_collect_entry(repo, number, args.review_bot))
        report = evaluate_reconciliation(
            policy, inventory, entries, evidence_source=source, requested_repos=requested,
            window_start=start, window_end=end, window_attestation=attested,
            collection_started_at=collection_started)
    except (InputError, DR.PolicyError, DR.DuplicateKeyError, RP.CatalogError, ValueError, OSError) as exc:
        sys.stderr.write(f"ERROR: {INV.sanitize_detail(str(exc)) or 'invalid input'}\n")
        return 1
    except RuntimeError as exc:
        sys.stderr.write(f"ERROR: {INV.sanitize_detail(str(exc)) or 'reconciliation failed'}\n")
        return 1
    if args.format == "markdown":
        sys.stdout.write(format_markdown(report))
    else:
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    if args.fail_on_unexplained and report["summary"]["discrepancies_unexplained"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
