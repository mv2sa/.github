#!/usr/bin/env python3
"""Report repository-rules drift against an explicit intended policy (item 1.3).

Compares the read-only inventory produced by ``scripts/inventory-rules.py`` with
a per-repository intended policy document and reports drift in four areas:

- ``checks``: required status-check contexts and strict required-check policy
- ``protection``: default-branch protection rules and required PR reviews
- ``pins``: reusable-workflow pins, step-action pinning, and SHA pinning policy
- ``reviewers``: Copilot rules, review gate, provenance, per-repo review, and
  central-review activation

The reporter is strictly read-only: it never mutates repository settings and
never creates issues, comments, checks, or routine alerts. Unlisted repositories
are reported as unmanaged and are never evaluated implicitly. Inaccessible or
incomplete observations are reported as ``indeterminate`` rather than drift.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any


SCHEMA_VERSION = 1
MAX_INPUT_FILE_BYTES = 50 * 1024 * 1024
MISSING = object()

WORKFLOW_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,120}\.ya?ml$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,80}$")
LOGIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\[\]-]{0,79}$")
CONTEXT_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,120}$")

CALLER_PIN_STATUSES = frozenset({"current", "local", "stale", "unpinned", "unknown"})
CALLER_REF_KINDS = frozenset({"sha", "local", "tag_or_branch"})

REVIEW_GATE_MODES = frozenset({"required", "advisory", "disabled", "required_without_emitter"})
PROVENANCE_MODES = frozenset(
    {
        "required",
        "advisory",
        "strict_unrequired",
        "advisory_required_check",
        "disabled",
        "required_without_emitter",
    }
)
PER_REPO_MODES = frozenset(
    {
        "disabled",
        "manual_caller",
        "rotation_caller",
        "copilot_watcher",
        "manual_caller+copilot_watcher",
        "rotation_caller+copilot_watcher",
    }
)

PROTECTION_BOOL_FIELDS = (
    "protected",
    "deletion_blocked",
    "non_fast_forward_blocked",
    "pull_request_required",
    "dismiss_stale_reviews_on_push",
    "required_review_thread_resolution",
)
CHECK_FIELDS = ("required_contexts", "strict_policy")
PROTECTION_FIELDS = PROTECTION_BOOL_FIELDS + ("required_approving_review_count",)
PIN_FIELDS = (
    "required_workflows",
    "allow_local",
    "require_step_action_pins",
    "sha_pinning_required",
    "approved_workflow_revisions",
)
REVIEWER_AREAS = ("copilot", "review_gate", "provenance", "per_repo_review", "central_review")
COPILOT_FIELDS = ("enabled", "review_on_push", "review_draft_pull_requests")
AREA_NAMES = ("checks", "protection", "pins", "reviewers")


def _load_inventory_module():
    script_path = Path(__file__).resolve().parent / "inventory-rules.py"
    spec = importlib.util.spec_from_file_location("_mv2sa_inventory_rules_for_drift", script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load sibling module {script_path.name}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


INV = _load_inventory_module()


class PolicyError(ValueError):
    """Raised when an intended-policy document violates the strict schema."""


class DuplicateKeyError(ValueError):
    """Raised when a JSON input object contains duplicate keys at any level."""


class ReportEntry:
    """Collects drift and indeterminate entries for one repository."""

    def __init__(self, repo: str) -> None:
        self.repo = repo
        self.drifts: list[dict[str, Any]] = []
        self.indeterminate: list[dict[str, Any]] = []

    def drift(
        self,
        area: str,
        field: str,
        expected: Any,
        actual: Any,
        details: dict[str, Any] | None = None,
    ) -> None:
        entry: dict[str, Any] = {
            "area": area,
            "field": field,
            "expected": expected,
            "actual": actual,
        }
        if details:
            entry["details"] = details
        self.drifts.append(entry)

    def unknown(
        self,
        area: str,
        field: str,
        reason: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        entry: dict[str, Any] = {
            "area": area,
            "field": field,
            "reason": reason or "unknown_observation",
        }
        if details:
            entry["details"] = details
        self.indeterminate.append(entry)


def _require_mapping(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise PolicyError(f"{path} must be a JSON object")
    return value


def _reject_unknown_keys(mapping: dict[str, Any], allowed: set[str] | frozenset[str], path: str) -> None:
    if any(key not in allowed for key in mapping):
        raise PolicyError(f"{path} contains unsupported key(s)")


def _require_bool(value: Any, path: str) -> bool:
    if not isinstance(value, bool):
        raise PolicyError(f"{path} must be a boolean")
    return value


def _require_non_negative_int(value: Any, path: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise PolicyError(f"{path} must be a non-negative integer")
    return value


def _require_string(
    value: Any,
    path: str,
    *,
    regex: re.Pattern[str] | None = None,
    max_len: int = 120,
) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > max_len
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        raise PolicyError(f"{path} must be a non-empty printable string")
    if regex is not None and not regex.fullmatch(value):
        raise PolicyError(f"{path} has an invalid format")
    return value


def _require_string_list(
    value: Any,
    path: str,
    *,
    regex: re.Pattern[str] | None = None,
) -> list[str]:
    if not isinstance(value, list):
        raise PolicyError(f"{path} must be a list of strings")
    result: list[str] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        token = _require_string(item, f"{path}[{index}]", regex=regex)
        if token in seen:
            raise PolicyError(f"{path} contains a duplicate entry")
        seen.add(token)
        result.append(token)
    return sorted(result)


def _validate_checks(raw: Any, path: str) -> dict[str, Any]:
    mapping = _require_mapping(raw, path)
    _reject_unknown_keys(mapping, set(CHECK_FIELDS), path)
    out: dict[str, Any] = {}
    if "required_contexts" in mapping:
        out["required_contexts"] = _require_string_list(
            mapping["required_contexts"], f"{path}.required_contexts", regex=CONTEXT_RE
        )
    if "strict_policy" in mapping:
        out["strict_policy"] = _require_bool(mapping["strict_policy"], f"{path}.strict_policy")
    if not out:
        raise PolicyError(f"{path} must define at least one check policy field")
    return out


def _validate_protection(raw: Any, path: str) -> dict[str, Any]:
    mapping = _require_mapping(raw, path)
    _reject_unknown_keys(mapping, set(PROTECTION_FIELDS), path)
    out: dict[str, Any] = {}
    for field in PROTECTION_BOOL_FIELDS:
        if field in mapping:
            out[field] = _require_bool(mapping[field], f"{path}.{field}")
    if "required_approving_review_count" in mapping:
        out["required_approving_review_count"] = _require_non_negative_int(
            mapping["required_approving_review_count"],
            f"{path}.required_approving_review_count",
        )
    if not out:
        raise PolicyError(f"{path} must define at least one protection policy field")
    return out


def _validate_pins(raw: Any, path: str) -> dict[str, Any]:
    mapping = _require_mapping(raw, path)
    _reject_unknown_keys(mapping, set(PIN_FIELDS), path)
    out: dict[str, Any] = {}
    if "required_workflows" in mapping:
        out["required_workflows"] = _require_string_list(
            mapping["required_workflows"], f"{path}.required_workflows", regex=WORKFLOW_NAME_RE
        )
    for field in ("allow_local", "require_step_action_pins", "sha_pinning_required"):
        if field in mapping:
            out[field] = _require_bool(mapping[field], f"{path}.{field}")
    if "approved_workflow_revisions" in mapping:
        raw_revisions = _require_mapping(
            mapping["approved_workflow_revisions"], f"{path}.approved_workflow_revisions"
        )
        approved: dict[str, list[str]] = {}
        for index, (raw_workflow, raw_shas) in enumerate(raw_revisions.items()):
            workflow = _require_string(
                raw_workflow,
                f"{path}.approved_workflow_revisions key[{index}]",
                regex=WORKFLOW_NAME_RE,
            )
            if not isinstance(raw_shas, list) or not raw_shas:
                raise PolicyError(
                    f"{path}.approved_workflow_revisions[{workflow}] must be a non-empty list of commit SHAs"
                )
            shas: list[str] = []
            for sha_index, raw_sha in enumerate(raw_shas):
                sha = _require_string(
                    raw_sha,
                    f"{path}.approved_workflow_revisions[{workflow}][{sha_index}]",
                    regex=INV.SHA_RE,
                )
                if sha in shas:
                    raise PolicyError(
                        f"{path}.approved_workflow_revisions[{workflow}] contains a duplicate SHA"
                    )
                shas.append(sha)
            approved[workflow] = sorted(shas)
        out["approved_workflow_revisions"] = approved
    return out


def _validate_reviewers(raw: Any, path: str) -> dict[str, Any]:
    mapping = _require_mapping(raw, path)
    _reject_unknown_keys(mapping, set(REVIEWER_AREAS), path)
    out: dict[str, Any] = {}

    if "copilot" in mapping:
        copilot = _require_mapping(mapping["copilot"], f"{path}.copilot")
        _reject_unknown_keys(copilot, set(COPILOT_FIELDS), f"{path}.copilot")
        if not copilot:
            raise PolicyError(f"{path}.copilot must define at least one field")
        out["copilot"] = {
            field: _require_bool(copilot[field], f"{path}.copilot.{field}")
            for field in COPILOT_FIELDS
            if field in copilot
        }

    if "review_gate" in mapping:
        gate = _require_mapping(mapping["review_gate"], f"{path}.review_gate")
        allowed = {"effective_mode", "review_bot_login"}
        _reject_unknown_keys(gate, allowed, f"{path}.review_gate")
        if not gate:
            raise PolicyError(f"{path}.review_gate must define at least one field")
        gate_out: dict[str, Any] = {}
        if "effective_mode" in gate:
            mode = _require_string(gate["effective_mode"], f"{path}.review_gate.effective_mode")
            if mode not in REVIEW_GATE_MODES:
                raise PolicyError(f"{path}.review_gate.effective_mode is not a supported mode")
            gate_out["effective_mode"] = mode
        if "review_bot_login" in gate:
            gate_out["review_bot_login"] = _require_string(
                gate["review_bot_login"], f"{path}.review_gate.review_bot_login", regex=LOGIN_RE
            )
        out["review_gate"] = gate_out

    if "provenance" in mapping:
        provenance = _require_mapping(mapping["provenance"], f"{path}.provenance")
        allowed = {"effective_mode", "scope"}
        _reject_unknown_keys(provenance, allowed, f"{path}.provenance")
        if not provenance:
            raise PolicyError(f"{path}.provenance must define at least one field")
        provenance_out: dict[str, Any] = {}
        if "effective_mode" in provenance:
            mode = _require_string(provenance["effective_mode"], f"{path}.provenance.effective_mode")
            if mode not in PROVENANCE_MODES:
                raise PolicyError(f"{path}.provenance.effective_mode is not a supported mode")
            provenance_out["effective_mode"] = mode
        if "scope" in provenance:
            provenance_out["scope"] = _require_string(
                provenance["scope"], f"{path}.provenance.scope", regex=TOKEN_RE
            )
        out["provenance"] = provenance_out

    if "per_repo_review" in mapping:
        per_repo = _require_mapping(mapping["per_repo_review"], f"{path}.per_repo_review")
        allowed = {"mode"}
        _reject_unknown_keys(per_repo, allowed, f"{path}.per_repo_review")
        if "mode" not in per_repo:
            raise PolicyError(f"{path}.per_repo_review must define mode")
        mode = _require_string(per_repo["mode"], f"{path}.per_repo_review.mode")
        if mode not in PER_REPO_MODES:
            raise PolicyError(f"{path}.per_repo_review.mode is not a supported mode")
        out["per_repo_review"] = {"mode": mode}

    if "central_review" in mapping:
        central = _require_mapping(mapping["central_review"], f"{path}.central_review")
        allowed = {"policy_eligible", "ineligible_reason"}
        _reject_unknown_keys(central, allowed, f"{path}.central_review")
        if not central:
            raise PolicyError(f"{path}.central_review must define at least one field")
        central_out: dict[str, Any] = {}
        if "policy_eligible" in central:
            central_out["policy_eligible"] = _require_bool(
                central["policy_eligible"], f"{path}.central_review.policy_eligible"
            )
        if "ineligible_reason" in central:
            reason = _require_string(
                central["ineligible_reason"], f"{path}.central_review.ineligible_reason", regex=TOKEN_RE
            )
            if central_out.get("policy_eligible") is True:
                raise PolicyError(f"{path}.central_review cannot be eligible and define ineligible_reason")
            central_out["ineligible_reason"] = reason
        out["central_review"] = central_out

    if not out:
        raise PolicyError(f"{path} must define at least one reviewer policy section")
    return out


def _validate_repo_policy(raw: Any, path: str) -> dict[str, Any]:
    mapping = _require_mapping(raw, path)
    _reject_unknown_keys(mapping, set(AREA_NAMES), path)
    out: dict[str, Any] = {}
    if "checks" in mapping:
        out["checks"] = _validate_checks(mapping["checks"], f"{path}.checks")
    if "protection" in mapping:
        out["protection"] = _validate_protection(mapping["protection"], f"{path}.protection")
    if "pins" in mapping:
        out["pins"] = _validate_pins(mapping["pins"], f"{path}.pins")
    if "reviewers" in mapping:
        out["reviewers"] = _validate_reviewers(mapping["reviewers"], f"{path}.reviewers")
    if not out:
        raise PolicyError(f"{path} must define at least one of checks, protection, pins, or reviewers")
    return out


def validate_policy(policy: Any) -> dict[str, Any]:
    mapping = _require_mapping(policy, "policy")
    _reject_unknown_keys(mapping, {"schema_version", "policy_id", "repositories"}, "policy")
    version = mapping.get("schema_version")
    if not isinstance(version, int) or isinstance(version, bool) or version != SCHEMA_VERSION:
        raise PolicyError(f"schema_version must be {SCHEMA_VERSION}")

    normalized: dict[str, Any] = {"schema_version": SCHEMA_VERSION}
    if "policy_id" in mapping:
        normalized["policy_id"] = _require_string(mapping["policy_id"], "policy_id", regex=TOKEN_RE)

    repositories = _require_mapping(mapping.get("repositories"), "repositories")
    repo_out: dict[str, Any] = {}
    for index, (raw_slug, raw_policy) in enumerate(repositories.items()):
        slug = _require_string(raw_slug, f"repositories[{index}] key", regex=INV.REPO_SLUG_RE, max_len=140)
        if slug.lower().endswith(("/.", "/..")) or "/.." in slug:
            raise PolicyError(f"repositories[{index}] key contains an unsafe path segment")
        key = slug.lower()
        if key in repo_out:
            raise PolicyError("repositories contains duplicate repository keys")
        repo_out[key] = _validate_repo_policy(raw_policy, f"repositories[{index}]")
    normalized["repositories"] = repo_out
    return normalized


def validate_inventory(inventory: Any) -> dict[str, Any]:
    if not isinstance(inventory, dict):
        raise ValueError("inventory must be a JSON object")
    version = inventory.get("schema_version")
    if not isinstance(version, int) or isinstance(version, bool) or version != SCHEMA_VERSION:
        raise ValueError(f"inventory schema_version must be {SCHEMA_VERSION}")
    repositories = inventory.get("repositories")
    if not isinstance(repositories, list):
        raise ValueError("inventory repositories must be a list")
    public_scope = inventory.get("scope") == "public-participating"
    for index, record in enumerate(repositories):
        if not isinstance(record, dict):
            raise ValueError(f"inventory repositories[{index}] must be an object")
        repo = record.get("repo")
        if not isinstance(repo, str) or not INV.REPO_SLUG_RE.fullmatch(repo):
            raise ValueError(f"inventory repositories[{index}] has an invalid repo slug")
        if public_scope:
            visibility = record.get("visibility")
            if not isinstance(visibility, str) or visibility.strip().lower() != "public":
                raise ValueError(
                    f"inventory repositories[{index}] is not confirmed public for public-participating scope"
                )
    return inventory


def policy_digest(policy: dict[str, Any]) -> str:
    canonical = json.dumps(policy, sort_keys=True, separators=(",", ":"))
    return f"sha256:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:12]}"


def _unknown_reason(container: dict[str, Any], fallback: str = "unknown_observation") -> str:
    for key in ("reason", "inactive_reason"):
        value = container.get(key)
        if isinstance(value, str) and value:
            return value
    return fallback


def _eval_checks(record: dict[str, Any], policy: dict[str, Any], out: ReportEntry) -> None:
    if "checks" not in policy:
        return
    checks_policy = policy["checks"]
    observed = record.get("required_checks")
    if not isinstance(observed, dict):
        for field in checks_policy:
            out.unknown("checks", f"checks.{field}", "missing_observation")
        return
    status = observed.get("status", MISSING)
    if status != "known":
        reason = _unknown_reason(observed) if status == "unknown" else "missing_observation"
        for field in checks_policy:
            out.unknown("checks", f"checks.{field}", reason)
        return

    if "required_contexts" in checks_policy:
        expected = checks_policy["required_contexts"]
        raw_contexts = observed.get("contexts", MISSING)
        if raw_contexts is MISSING:
            out.unknown("checks", "checks.required_contexts", "missing_observation")
        elif raw_contexts == "unknown":
            out.unknown("checks", "checks.required_contexts", _unknown_reason(observed))
        elif not isinstance(raw_contexts, list):
            out.unknown("checks", "checks.required_contexts", "missing_observation")
        else:
            actual = sorted({str(ctx) for ctx in raw_contexts if isinstance(ctx, str)})
            if expected != actual:
                details: dict[str, Any] = {}
                missing = sorted(set(expected) - set(actual))
                unexpected = sorted(set(actual) - set(expected))
                if missing:
                    details["missing"] = missing
                if unexpected:
                    details["unexpected"] = unexpected
                out.drift("checks", "checks.required_contexts", expected, actual, details or None)

    if "strict_policy" in checks_policy:
        expected = checks_policy["strict_policy"]
        actual = observed.get("strict_policy", MISSING)
        if actual is MISSING:
            out.unknown("checks", "checks.strict_policy", "missing_observation")
        elif actual == "unknown":
            out.unknown("checks", "checks.strict_policy", _unknown_reason(observed))
        elif actual != expected:
            out.drift("checks", "checks.strict_policy", expected, actual)


def _eval_protection(record: dict[str, Any], policy: dict[str, Any], out: ReportEntry) -> None:
    if "protection" not in policy:
        return
    protection_policy = policy["protection"]
    branch_rules = record.get("branch_rules")
    if not isinstance(branch_rules, dict):
        for field in protection_policy:
            out.unknown("protection", f"protection.{field}", "missing_observation")
        return
    branch_reason = _unknown_reason(branch_rules)

    if "protected" in protection_policy:
        expected = protection_policy["protected"]
        actual = branch_rules.get("protected", MISSING)
        if actual is MISSING:
            out.unknown("protection", "protection.protected", "missing_observation")
        elif actual == "unknown":
            out.unknown("protection", "protection.protected", branch_reason)
        elif not isinstance(actual, bool):
            out.unknown("protection", "protection.protected", "unknown_observation")
        elif actual != expected:
            out.drift("protection", "protection.protected", expected, actual)

    remaining = [field for field in protection_policy if field != "protected"]
    if not remaining:
        return
    effective = branch_rules.get("effective_rules", MISSING)
    if effective is MISSING:
        for field in remaining:
            out.unknown("protection", f"protection.{field}", "missing_observation")
        return
    if effective == "unknown":
        for field in remaining:
            out.unknown("protection", f"protection.{field}", branch_reason)
        return
    if not isinstance(effective, dict):
        for field in remaining:
            out.unknown("protection", f"protection.{field}", "missing_observation")
        return
    for field in remaining:
        expected = protection_policy[field]
        actual = effective.get(field, MISSING)
        if actual is MISSING:
            out.unknown("protection", f"protection.{field}", "missing_observation")
        elif actual == "unknown":
            out.unknown("protection", f"protection.{field}", branch_reason)
        elif actual != expected:
            out.drift("protection", f"protection.{field}", expected, actual)


def _caller_details(caller: dict[str, Any]) -> dict[str, Any]:
    return {
        "caller_file": caller.get("caller_file"),
        "job": caller.get("job"),
        "target_workflow": caller.get("target_workflow"),
        "ref_kind": caller.get("ref_kind"),
        "ref": caller.get("ref"),
    }


def _mode_value_is_unknown(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    return any(part == "unknown" for part in value.split("+"))


def _is_observed_workflow_name(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return False
    if "/" in value or "\\" in value:
        return False
    for suffix in (".yaml", ".yml"):
        if value.endswith(suffix):
            stem = value[: -len(suffix)]
            return bool(stem) and stem not in (".", "..")
    return False


def _approved_sha_present(approved_revisions: Any, ref: Any) -> bool:
    if not isinstance(approved_revisions, dict) or not isinstance(ref, str):
        return False
    return any(
        isinstance(shas, list) and ref in shas
        for shas in approved_revisions.values()
    )


def _classify_caller(
    caller: dict[str, Any],
    *,
    approved_revisions: Any,
    allow_local: bool,
    complete: bool,
    incomplete_reason: str | None,
    source_head_unknown: bool,
) -> dict[str, Any]:
    details = _caller_details(caller)
    target = caller.get("target_workflow")
    identity_valid = _is_observed_workflow_name(target)
    if not identity_valid:
        reason = (
            "missing_observation"
            if "target_workflow" not in caller or target is None or target == ""
            else "malformed_observation"
        )
        if _approved_sha_present(approved_revisions, caller.get("ref")):
            details = {**details, "approval_ambiguous": True}
        return {"outcome": "indeterminate", "reason": reason, "details": details}

    def indeterminate(reason: str) -> dict[str, Any]:
        return {"outcome": "indeterminate", "reason": reason, "details": details}

    def clean() -> dict[str, Any]:
        return {"outcome": "clean", "details": details}

    def drift(status: str) -> dict[str, Any]:
        return {
            "outcome": "drift",
            "expected": "current",
            "actual": status,
            "details": details,
        }

    status = caller.get("pin_status", MISSING)
    if status is MISSING or status is None:
        return indeterminate("missing_observation")
    if not isinstance(status, str) or status not in CALLER_PIN_STATUSES:
        return indeterminate("malformed_observation")

    kind = caller.get("ref_kind", MISSING)
    if kind is MISSING or kind is None:
        return indeterminate("missing_observation")
    if not isinstance(kind, str) or kind not in CALLER_REF_KINDS:
        return indeterminate("malformed_observation")

    if "ref" not in caller:
        return indeterminate("missing_observation")
    ref = caller.get("ref")

    if status == "local":
        if kind != "local" or ref is not None:
            return indeterminate("malformed_observation")
        return clean() if allow_local else drift("local")

    if status == "unpinned":
        if (
            kind != "tag_or_branch"
            or not isinstance(ref, str)
            or not ref
            or INV.SHA_RE.fullmatch(ref) is not None
        ):
            return indeterminate("malformed_observation")
        return drift("unpinned")

    # current, stale, and unknown pins come only from SHA references.
    if kind != "sha" or not isinstance(ref, str) or INV.SHA_RE.fullmatch(ref) is None:
        return indeterminate("malformed_observation")

    approved_shas = (
        approved_revisions.get(target) if isinstance(approved_revisions, dict) else None
    )
    if isinstance(approved_shas, list) and ref in approved_shas:
        return clean()
    if status == "current":
        return clean()
    if status == "stale":
        return drift("stale")
    if source_head_unknown:
        return indeterminate("source_head_unknown")
    if not complete:
        return indeterminate(incomplete_reason or "workflows_incomplete")
    return indeterminate("unknown_pin_status")


def _eval_pins(
    record: dict[str, Any],
    policy: dict[str, Any],
    out: ReportEntry,
    inventory: dict[str, Any],
) -> None:
    if "pins" not in policy:
        return
    pins_policy = policy["pins"]
    workflows_raw = record.get("workflows")
    workflows = workflows_raw if isinstance(workflows_raw, dict) else {}
    complete_observed = workflows.get("complete", MISSING) if isinstance(workflows_raw, dict) else MISSING
    complete = complete_observed is True
    if complete:
        incomplete_reason = None
    elif complete_observed is False:
        incomplete_reason = "workflows_incomplete"
    else:
        incomplete_reason = "missing_observation"
    raw_callers = workflows.get("reusable_callers", MISSING)
    callers_known = isinstance(raw_callers, list)
    caller_entries = raw_callers if callers_known else []
    callers: list[dict[str, Any]] = []
    invalid_caller_count = 0
    missing_identity_count = 0
    valid_identities: set[str] = set()
    for entry in caller_entries:
        if not isinstance(entry, dict):
            invalid_caller_count += 1
            continue
        callers.append(entry)
        target = entry.get("target_workflow")
        if _is_observed_workflow_name(target):
            valid_identities.add(target)
        else:
            missing_identity_count += 1
    caller_identities_complete = (
        callers_known and invalid_caller_count == 0 and missing_identity_count == 0
    )
    callers.sort(
        key=lambda c: (
            str(c.get("caller_file") or ""),
            str(c.get("job") or ""),
            str(c.get("target_workflow") or ""),
        )
    )
    actual_workflows = sorted(valid_identities)

    if "required_workflows" in pins_policy:
        expected = pins_policy["required_workflows"]
        if not callers_known:
            out.unknown("pins", "pins.required_workflows", "missing_observation")
        else:
            missing = sorted(set(expected) - set(actual_workflows))
            if missing:
                if complete and caller_identities_complete:
                    out.drift(
                        "pins",
                        "pins.required_workflows",
                        expected,
                        actual_workflows,
                        {"missing": missing},
                    )
                elif complete:
                    out.unknown(
                        "pins",
                        "pins.required_workflows",
                        "missing_observation",
                        {"missing": missing},
                    )
                else:
                    out.unknown(
                        "pins",
                        "pins.required_workflows",
                        incomplete_reason,
                        {"missing": missing},
                    )

    if not complete or not callers_known or not caller_identities_complete:
        parse_errors = workflows.get("parse_errors")
        coverage_details: dict[str, Any] = {}
        if isinstance(parse_errors, list):
            cleaned_errors = [str(name) for name in parse_errors if isinstance(name, str)]
            if cleaned_errors:
                coverage_details["parse_errors"] = cleaned_errors
        if invalid_caller_count:
            coverage_details["invalid_callers"] = invalid_caller_count
        if missing_identity_count:
            coverage_details["missing_identity"] = missing_identity_count
        if not complete:
            coverage_reason = incomplete_reason
        else:
            coverage_reason = "missing_observation"
        out.unknown(
            "pins",
            "pins.reusable_callers",
            coverage_reason,
            coverage_details or None,
        )

    allow_local = pins_policy.get("allow_local") is True
    approved_revisions = pins_policy.get("approved_workflow_revisions")
    central = inventory.get("central_review") if isinstance(inventory.get("central_review"), dict) else {}
    source_head_unknown = central.get("head_sha") in (None, "", "unknown")
    for caller in callers:
        result = _classify_caller(
            caller,
            approved_revisions=approved_revisions,
            allow_local=allow_local,
            complete=complete,
            incomplete_reason=incomplete_reason,
            source_head_unknown=source_head_unknown,
        )
        outcome = result["outcome"]
        if outcome == "clean":
            continue
        if outcome == "drift":
            out.drift(
                "pins",
                "pins.reusable_callers",
                result["expected"],
                result["actual"],
                result["details"],
            )
            continue
        out.unknown(
            "pins",
            "pins.reusable_callers",
            result["reason"],
            result["details"],
        )

    if pins_policy.get("require_step_action_pins") is True:
        actual = workflows.get("step_actions_unpinned", MISSING) if workflows else MISSING
        actual_count = actual if isinstance(actual, int) and not isinstance(actual, bool) else None
        if actual_count is not None and actual_count > 0:
            out.drift("pins", "pins.step_actions_unpinned", 0, actual_count)
        if not complete:
            out.unknown("pins", "pins.step_actions_unpinned", incomplete_reason)
        elif actual_count is None:
            reason = "missing_observation" if actual is MISSING else "unknown_observation"
            out.unknown("pins", "pins.step_actions_unpinned", reason)

    if "sha_pinning_required" in pins_policy:
        expected = pins_policy["sha_pinning_required"]
        actions_permissions = (
            workflows.get("actions_permissions", MISSING) if workflows else MISSING
        )
        if not isinstance(actions_permissions, dict):
            reason = "missing_observation" if actions_permissions is MISSING else "unknown_observation"
            out.unknown("pins", "pins.sha_pinning_required", reason)
        else:
            actual = actions_permissions.get("sha_pinning_required", MISSING)
            if actual is MISSING:
                out.unknown("pins", "pins.sha_pinning_required", "missing_observation")
            elif actual == "unknown":
                out.unknown(
                    "pins",
                    "pins.sha_pinning_required",
                    _unknown_reason(actions_permissions),
                )
            elif not isinstance(actual, bool):
                out.unknown("pins", "pins.sha_pinning_required", "unknown_observation")
            elif actual != expected:
                out.drift("pins", "pins.sha_pinning_required", expected, actual)


def _eval_copilot(record: dict[str, Any], policy: dict[str, Any], out: ReportEntry) -> None:
    copilot_policy = policy.get("copilot")
    if not isinstance(copilot_policy, dict):
        return
    copilot_obs = record.get("copilot")
    if not isinstance(copilot_obs, dict):
        for field in copilot_policy:
            out.unknown("reviewers", f"reviewers.copilot.{field}", "missing_observation")
        return
    rule = copilot_obs.get("ruleset_rule")
    if not isinstance(rule, dict):
        for field in copilot_policy:
            out.unknown("reviewers", f"reviewers.copilot.{field}", "missing_observation")
        return
    status = rule.get("status", MISSING)
    if status != "known":
        reason = _unknown_reason(rule) if status == "unknown" else "missing_observation"
        for field in copilot_policy:
            out.unknown("reviewers", f"reviewers.copilot.{field}", reason)
        return
    for field, expected in copilot_policy.items():
        actual = rule.get(field, MISSING)
        if actual is MISSING:
            out.unknown("reviewers", f"reviewers.copilot.{field}", "missing_observation")
        elif actual == "unknown":
            out.unknown("reviewers", f"reviewers.copilot.{field}", _unknown_reason(rule))
        elif actual != expected:
            out.drift("reviewers", f"reviewers.copilot.{field}", expected, actual)


def _eval_named_section(
    observed_section: Any,
    section_policy: dict[str, Any],
    section_name: str,
    out: ReportEntry,
    default_reason: str = "unknown_observation",
) -> None:
    if not isinstance(observed_section, dict):
        for field in section_policy:
            out.unknown("reviewers", f"reviewers.{section_name}.{field}", "missing_observation")
        return
    for field, expected in section_policy.items():
        actual = observed_section.get(field, MISSING)
        field_name = f"reviewers.{section_name}.{field}"
        if actual is MISSING:
            out.unknown("reviewers", field_name, "missing_observation")
        elif actual == "unknown":
            out.unknown("reviewers", field_name, _unknown_reason(observed_section, default_reason))
        elif actual != expected:
            out.drift("reviewers", field_name, expected, actual)


def _eval_reviewers(record: dict[str, Any], policy: dict[str, Any], out: ReportEntry) -> None:
    if "reviewers" not in policy:
        return
    reviewers_policy = policy["reviewers"]
    reviewers_obs = record.get("reviewers") if isinstance(record.get("reviewers"), dict) else {}

    if "copilot" in reviewers_policy:
        _eval_copilot(record, reviewers_policy, out)

    if "review_gate" in reviewers_policy:
        observed = reviewers_obs.get("review_gate")
        _eval_named_section(observed, reviewers_policy["review_gate"], "review_gate", out)

    if "provenance" in reviewers_policy:
        observed = record.get("provenance")
        _eval_named_section(observed, reviewers_policy["provenance"], "provenance", out)

    if "per_repo_review" in reviewers_policy:
        observed = reviewers_obs.get("per_repo_review")
        expected = reviewers_policy["per_repo_review"]["mode"]
        if not isinstance(observed, dict):
            out.unknown("reviewers", "reviewers.per_repo_review.mode", "missing_observation")
        else:
            actual = observed.get("mode", MISSING)
            if actual is MISSING:
                out.unknown("reviewers", "reviewers.per_repo_review.mode", "missing_observation")
            elif _mode_value_is_unknown(actual):
                workflows = record.get("workflows") if isinstance(record.get("workflows"), dict) else {}
                complete = workflows.get("complete", MISSING)
                if complete is False:
                    reason = "workflows_incomplete"
                elif complete is True:
                    reason = "unknown_observation"
                else:
                    reason = "missing_observation"
                out.unknown("reviewers", "reviewers.per_repo_review.mode", reason)
            elif actual != expected:
                out.drift("reviewers", "reviewers.per_repo_review.mode", expected, actual)

    if "central_review" in reviewers_policy:
        observed = reviewers_obs.get("central_review")
        central_policy = reviewers_policy["central_review"]
        if not isinstance(observed, dict):
            for field in central_policy:
                out.unknown("reviewers", f"reviewers.central_review.{field}", "missing_observation")
            return
        policy_eligible = observed.get("policy_eligible", MISSING)
        if "policy_eligible" in central_policy:
            expected = central_policy["policy_eligible"]
            if policy_eligible is MISSING:
                out.unknown("reviewers", "reviewers.central_review.policy_eligible", "missing_observation")
            elif policy_eligible == "unknown":
                out.unknown("reviewers", "reviewers.central_review.policy_eligible", "unknown_observation")
            elif policy_eligible != expected:
                out.drift("reviewers", "reviewers.central_review.policy_eligible", expected, policy_eligible)
        if "ineligible_reason" in central_policy:
            expected = central_policy["ineligible_reason"]
            actual = observed.get("ineligible_reason", MISSING)
            if actual is MISSING:
                if policy_eligible is True:
                    out.drift("reviewers", "reviewers.central_review.ineligible_reason", expected, None)
                elif policy_eligible == "unknown":
                    out.unknown("reviewers", "reviewers.central_review.ineligible_reason", "unknown_observation")
                else:
                    out.unknown("reviewers", "reviewers.central_review.ineligible_reason", "missing_observation")
            elif actual == "unknown":
                out.unknown(
                    "reviewers",
                    "reviewers.central_review.ineligible_reason",
                    _unknown_reason(observed),
                )
            elif actual != expected:
                out.drift("reviewers", "reviewers.central_review.ineligible_reason", expected, actual)


def _count_inventory_unknowns(inventory: dict[str, Any]) -> int:
    total = 0
    for record in inventory.get("repositories", []):
        if isinstance(record, dict) and isinstance(record.get("unknowns"), list):
            total += len(record["unknowns"])
    central = inventory.get("central_review")
    if isinstance(central, dict) and isinstance(central.get("unknowns"), list):
        total += len(central["unknowns"])
    discovery = inventory.get("discovery_unknowns")
    if isinstance(discovery, list):
        total += len(discovery)
    return total


def evaluate_drift(
    inventory: dict[str, Any],
    policy: dict[str, Any],
    *,
    evaluated_at: str | None = None,
) -> dict[str, Any]:
    validated_inventory = validate_inventory(inventory)
    validated_policy = validate_policy(policy)

    records_by_slug: dict[str, dict[str, Any]] = {}
    for record in validated_inventory["repositories"]:
        slug = record["repo"].lower()
        if slug in records_by_slug:
            raise ValueError("inventory contains duplicate repository entry")
        records_by_slug[slug] = record

    policy_repos: dict[str, Any] = validated_policy["repositories"]
    results: list[dict[str, Any]] = []
    drift_counts_by_area = {area: 0 for area in AREA_NAMES}
    drift_total = 0
    indeterminate_total = 0

    for slug in sorted(policy_repos):
        record = records_by_slug.get(slug)
        if record is None:
            continue
        repo_policy = policy_repos[slug]
        entry = ReportEntry(record["repo"])
        _eval_checks(record, repo_policy, entry)
        _eval_protection(record, repo_policy, entry)
        _eval_pins(record, repo_policy, entry, validated_inventory)
        _eval_reviewers(record, repo_policy, entry)
        for item in entry.drifts:
            drift_counts_by_area[item["area"]] = drift_counts_by_area.get(item["area"], 0) + 1
        drift_total += len(entry.drifts)
        indeterminate_total += len(entry.indeterminate)
        status = "drift" if entry.drifts else ("indeterminate" if entry.indeterminate else "clean")
        results.append(
            {
                "repo": record["repo"],
                "status": status,
                "drift": entry.drifts,
                "indeterminate": entry.indeterminate,
            }
        )

    missing_slugs = [slug for slug in sorted(policy_repos) if slug not in records_by_slug]
    if validated_inventory.get("scope") == "public-participating":
        missing = [
            {"repo": "<redacted>", "reason": "not_in_inventory", "redacted": True}
            for _slug in missing_slugs
        ]
    else:
        missing = [{"repo": slug, "reason": "not_in_inventory"} for slug in missing_slugs]
    unmanaged = sorted(
        record["repo"]
        for slug, record in records_by_slug.items()
        if slug not in policy_repos
    )
    if drift_total:
        overall_status = "drift"
    elif indeterminate_total or missing:
        overall_status = "indeterminate"
    else:
        overall_status = "clean"

    summary = {
        "repositories_evaluated": len(results),
        "repositories_with_drift": sum(1 for item in results if item["drift"]),
        "drift_count": drift_total,
        "drift_counts_by_area": drift_counts_by_area,
        "indeterminate_count": indeterminate_total,
        "repositories_with_indeterminate": sum(1 for item in results if item["indeterminate"]),
        "missing_from_inventory_count": len(missing),
        "unmanaged_count": len(unmanaged),
        "inventory_unknown_count": _count_inventory_unknowns(validated_inventory),
    }

    return {
        "schema_version": SCHEMA_VERSION,
        "policy_id": validated_policy.get("policy_id") or "unnamed",
        "policy_digest": policy_digest(validated_policy),
        "evaluated_at": evaluated_at
        or datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "inventory_generated_at": validated_inventory.get("generated_at"),
        "inventory_scope": validated_inventory.get("scope"),
        "status": overall_status,
        "summary": summary,
        "repositories": results,
        "missing_repositories": missing,
        "unmanaged_repositories": unmanaged,
    }


def _fmt_value(value: Any) -> str:
    rendered = json.dumps(value, sort_keys=True, ensure_ascii=True)
    if len(rendered) > 200:
        rendered = rendered[:197] + "..."
    return rendered


def _load_workflow_compatibility_module():
    mod_name = "_mv2sa_workflow_compatibility_for_drift"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    script_path = Path(__file__).resolve().parent / "workflow-compatibility.py"
    spec = importlib.util.spec_from_file_location(mod_name, script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load sibling module {script_path.name}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def format_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    by_area = summary["drift_counts_by_area"]
    area_parts = ", ".join(f"{area}={by_area.get(area, 0)}" for area in AREA_NAMES)
    lines = [
        "# Repository Rules Drift Report",
        "",
        f"- **Status:** `{report['status']}` | **Policy:** `{report['policy_id']}` "
        f"(`{report['policy_digest']}`) | **Inventory generated:** `{report['inventory_generated_at']}`",
        f"- **Repositories evaluated:** {summary['repositories_evaluated']} "
        f"(drift={summary['repositories_with_drift']}, drift entries={summary['drift_count']} "
        f"[{area_parts}], indeterminate={summary['indeterminate_count']}, "
        f"unmanaged={summary['unmanaged_count']}, missing={summary['missing_from_inventory_count']})",
        "",
        "| Repository | Status | Drift | Indeterminate |",
        "| --- | --- | ---: | ---: |",
    ]
    for item in report["repositories"]:
        lines.append(
            f"| `{item['repo']}` | {item['status']} | {len(item['drift'])} | {len(item['indeterminate'])} |"
        )

    drift_repos = [item for item in report["repositories"] if item["drift"]]
    if drift_repos:
        lines.extend(["", "## Drift details", ""])
        for item in drift_repos:
            lines.append(f"### `{item['repo']}`")
            for drift in item["drift"]:
                detail = f"; details `{_fmt_value(drift['details'])}`" if drift.get("details") else ""
                lines.append(
                    f"- **`{drift['field']}`**: expected `{_fmt_value(drift['expected'])}`; "
                    f"actual `{_fmt_value(drift['actual'])}`{detail}"
                )
            lines.append("")

    indeterminate_repos = [item for item in report["repositories"] if item["indeterminate"]]
    if indeterminate_repos:
        lines.extend(["## Indeterminate checks", ""])
        for item in indeterminate_repos:
            lines.append(f"### `{item['repo']}`")
            for entry in item["indeterminate"]:
                detail = f"; details `{_fmt_value(entry['details'])}`" if entry.get("details") else ""
                lines.append(f"- **`{entry['field']}`**: `{entry['reason']}`{detail}")
            lines.append("")

    if report["missing_repositories"]:
        lines.extend(["## Policy repositories missing from inventory", ""])
        for entry in report["missing_repositories"]:
            suffix = " (identifier redacted in public scope)" if entry.get("redacted") else ""
            lines.append(f"- `{entry['repo']}`: `{entry['reason']}`{suffix}")
        lines.append("")

    if report["unmanaged_repositories"]:
        lines.extend(["## Unmanaged inventory repositories", ""])
        lines.append(
            "These repositories are present in the inventory but intentionally not evaluated because "
            "they are absent from the policy:"
        )
        lines.append("")
        for repo in report["unmanaged_repositories"]:
            lines.append(f"- `{repo}`")
        lines.append("")

    if isinstance(report.get("workflow_compatibility"), dict):
        wc = _load_workflow_compatibility_module()
        lines.append("")
        lines.append(wc.format_markdown(report["workflow_compatibility"], heading_level=2).rstrip())
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _decode_json_no_duplicates(raw_text: str, *, label: str) -> Any:
    def _hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise DuplicateKeyError(f"{label} contains duplicate JSON key")
            result[key] = value
        return result

    try:
        return json.loads(raw_text, object_pairs_hook=_hook)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label} is not valid JSON: {exc.msg}") from exc


def _checked_input_path(raw_path: str) -> str:
    if not isinstance(raw_path, str) or not raw_path or "\x00" in raw_path:
        raise ValueError("Invalid input file path")
    resolved = os.path.realpath(raw_path)
    allowed_roots = (
        os.path.realpath(os.getcwd()),
        os.path.realpath(tempfile.gettempdir()),
    )
    if not any(resolved == root or resolved.startswith(root + os.sep) for root in allowed_roots):
        raise ValueError("Input file path must reside within the working directory or temporary directory")
    if not os.path.isfile(resolved):
        raise ValueError("Input file does not exist or is not a regular file")
    if os.path.getsize(resolved) > MAX_INPUT_FILE_BYTES:
        raise ValueError("Input file exceeds maximum allowed size")
    return resolved


def _read_input_text(raw_path: str) -> str:
    resolved = _checked_input_path(raw_path)
    with open(resolved, "r", encoding="utf-8") as handle:
        return handle.read()


def _validate_cli(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    if not INV.OWNER_RE.fullmatch(args.owner):
        parser.error("Invalid --owner value")
    for slug in args.repo:
        if not INV.REPO_SLUG_RE.fullmatch(slug) or slug.endswith(("/.", "/..")):
            parser.error("Invalid --repo value: expected <owner>/<repo>")
    if args.inventory and args.stdin_snapshot:
        parser.error("--inventory and --stdin-snapshot are mutually exclusive")
    if (args.revision_snapshot or args.repo_root or args.target_rev) and not args.workflow_compatibility:
        parser.error("--revision-snapshot, --repo-root, and --target-rev require --workflow-compatibility")


def _validate_inventory_scope(inventory: dict[str, Any], requested_scope: str) -> None:
    if requested_scope == "public-participating" and inventory.get("scope") != "public-participating":
        raise ValueError("inventory scope is incompatible with requested --scope public-participating")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", required=True, help="Path to the intended per-repository policy JSON")
    parser.add_argument(
        "--inventory",
        default=None,
        help="Path to inventory-rules.py JSON output (skips GitHub API collection)",
    )
    parser.add_argument(
        "--stdin-snapshot",
        action="store_true",
        help="Read offline raw API snapshot JSON from stdin instead of calling gh api",
    )
    parser.add_argument("--owner", default=INV.DEFAULT_OWNER, help=f"GitHub owner/org (default: {INV.DEFAULT_OWNER})")
    parser.add_argument(
        "--repo",
        action="append",
        default=[],
        help="Explicit <owner>/<repo> to inventory (repeatable; overrides discovery)",
    )
    parser.add_argument(
        "--scope",
        choices=("participating", "public-participating", "all"),
        default="participating",
        help="Visibility/participation scope for collection (default: participating)",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Output format (default: json)",
    )
    parser.add_argument(
        "--fail-on-drift",
        action="store_true",
        help="Return exit status 1 when drift is detected (default: 0 after reporting)",
    )
    parser.add_argument(
        "--workflow-compatibility",
        default=None,
        help="Optional path to workflow compatibility catalog JSON (appends read-only compatibility report)",
    )
    parser.add_argument(
        "--revision-snapshot",
        default=None,
        help="Optional offline revision DAG snapshot JSON (used with --workflow-compatibility)",
    )
    parser.add_argument(
        "--repo-root",
        default=None,
        help="Optional local central-repository checkout path (used with --workflow-compatibility)",
    )
    parser.add_argument(
        "--target-rev",
        default=None,
        help="Optional target central-repository revision SHA/ref (used with --workflow-compatibility)",
    )
    args = parser.parse_args(argv)
    _validate_cli(args, parser)

    try:
        policy = _decode_json_no_duplicates(_read_input_text(args.policy), label="policy")
    except DuplicateKeyError as exc:
        detail = INV.sanitize_detail(str(exc)) or "duplicate policy key"
        sys.stderr.write(f"ERROR: invalid policy: {detail}\n")
        return 1
    except (ValueError, OSError) as exc:
        detail = INV.sanitize_detail(str(exc)) or "invalid input"
        sys.stderr.write(f"ERROR: {detail}\n")
        return 1

    try:
        if args.inventory:
            inventory = _decode_json_no_duplicates(_read_input_text(args.inventory), label="inventory")
            source_kind = "provided_snapshot"
        elif args.stdin_snapshot:
            snapshot = _decode_json_no_duplicates(sys.stdin.read(), label="snapshot")
            if not isinstance(snapshot, dict):
                raise ValueError("snapshot must be a JSON object")
            client: Any = INV.SnapshotClient(snapshot)
            inventory = INV.collect_inventory(
                client,
                owner=args.owner,
                repos=args.repo or None,
                scope=args.scope,
            )
            source_kind = "synthetic_fixture"
        else:
            client = INV.GhApiClient()
            inventory = INV.collect_inventory(
                client,
                owner=args.owner,
                repos=args.repo or None,
                scope=args.scope,
            )
            source_kind = "observed_deployed_state"
        if not isinstance(inventory, dict):
            raise ValueError("inventory must be a JSON object")
        _validate_inventory_scope(inventory, args.scope)
        report = evaluate_drift(inventory, policy)
        if args.workflow_compatibility:
            wc = _load_workflow_compatibility_module()
            compat_raw = _decode_json_no_duplicates(
                _read_input_text(args.workflow_compatibility), label="compatibility catalog"
            )
            if args.revision_snapshot:
                rev_snap = _decode_json_no_duplicates(
                    _read_input_text(args.revision_snapshot), label="revision snapshot"
                )
                rev_source: Any = wc.SnapshotRevisionSource(rev_snap)
            else:
                rev_source = wc.GitRevisionSource(wc._resolve_repo_root(args.repo_root))
            report["workflow_compatibility"] = wc.evaluate_workflow_compatibility(
                inventory,
                compatibility_catalog=compat_raw,
                policy=policy,
                drift_report=report,
                rev_source=rev_source,
                target_rev=args.target_rev,
                inventory_source=source_kind,
                evaluated_at=report["evaluated_at"],
            )
    except DuplicateKeyError as exc:
        detail = INV.sanitize_detail(str(exc)) or "duplicate JSON key"
        sys.stderr.write(f"ERROR: {detail}\n")
        return 1
    except PolicyError as exc:
        detail = INV.sanitize_detail(str(exc)) or "invalid policy input"
        sys.stderr.write(f"ERROR: invalid policy: {detail}\n")
        return 1
    except (ValueError, OSError) as exc:
        detail = INV.sanitize_detail(str(exc)) or "invalid input"
        sys.stderr.write(f"ERROR: {detail}\n")
        return 1

    if args.format == "markdown":
        sys.stdout.write(format_markdown(report))
    else:
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    if args.fail_on_drift and report["summary"]["drift_count"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
