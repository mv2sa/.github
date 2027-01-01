#!/usr/bin/env python3
"""Read-only workflow revision compatibility and migration reporting (item 5.4).

Reuses ``scripts/inventory-rules.py``, ``scripts/resolve-policy.py``, and
``scripts/report-drift.py`` to separate reference immutability, revision
freshness, explicit policy approval and drift, structural workflow_call
compatibility, sparse reviewed compatibility evidence, migration necessity,
and explicit uncertainty. Strictly read-only.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

import yaml


SCHEMA_VERSION = 1

COMPATIBILITY_CATALOG_KEYS = frozenset({"schema_version", "catalog_id", "owner", "source_repo", "workflows"})
WORKFLOW_SPEC_KEYS = frozenset({"path", "dependencies", "assessed_through", "supported_revisions", "changes"})
SUPPORTED_REVISION_KEYS = frozenset({"commit_sha", "status", "applies_when", "rationale", "evidence"})
CHANGE_KEYS = frozenset(
    {
        "id", "commit_sha", "summary", "impact", "migration_necessity",
        "compatibility_of_older_revisions", "categories", "applies_when",
        "required_triggers", "prerequisites", "evidence",
    }
)
APPLIES_WHEN_KEYS = frozenset({"inputs"})

SUPPORTED_STATUSES = frozenset({"supported", "deprecated", "unsupported"})
CHANGE_IMPACTS = frozenset(
    {"no_caller_impact", "optional_feature", "behavior_change", "required_fix", "breaking_caller_change"}
)
MIGRATION_NECESSITIES = frozenset({"none", "optional", "review_required", "required"})
OLDER_COMPATIBILITIES = frozenset(
    {"compatible", "compatible_missing_optional", "review_required", "incompatible_missing_required"}
)
CHANGE_CATEGORIES = frozenset(
    {
        "inputs", "defaults", "secrets", "permissions", "outputs", "triggers",
        "routing", "approval", "sensitive_paths", "provenance",
        "dispatch_recovery", "dependencies", "labels",
    }
)
RECOMMENDATION_VALUES = (
    "migration_required",
    "review_required_before_migration",
    "unknown_insufficient_evidence",
    "optional_upgrade",
    "keep_pin",
    "not_applicable",
)
COMPATIBILITY_VALUES = (
    "incompatible_caller_requirements",
    "incompatible_missing_required",
    "compatible_with_behavior_differences",
    "unknown",
    "compatible_missing_optional",
    "compatible",
    "compatible_unchanged",
    "not_applicable",
)
SOURCE_KINDS = ("observed_deployed_state", "provided_snapshot", "synthetic_fixture")

IMPACT_ALLOWED_NECESSITY: dict[str, frozenset[str]] = {
    "no_caller_impact": frozenset({"none"}),
    "optional_feature": frozenset({"none", "optional"}),
    "behavior_change": frozenset({"optional", "review_required"}),
    "required_fix": frozenset({"required"}),
    "breaking_caller_change": frozenset({"review_required", "required"}),
}
IMPACT_ALLOWED_OLDER_COMPAT: dict[str, frozenset[str]] = {
    "no_caller_impact": frozenset({"compatible"}),
    "optional_feature": frozenset({"compatible", "compatible_missing_optional"}),
    "behavior_change": frozenset({"compatible_missing_optional", "review_required"}),
    "required_fix": frozenset({"incompatible_missing_required"}),
    "breaking_caller_change": OLDER_COMPATIBILITIES,
}

PERM_LEVELS: dict[str, int] = {"none": 0, "read": 1, "write": 2}
RESTRICTED_DEFAULT_READ_SCOPES = frozenset({"contents", "packages"})
IMPLICIT_INPUT_DEFAULTS: dict[str, Any] = {"boolean": False, "number": 0, "string": ""}
DEFAULT_TRIGGER_TYPES: dict[str, frozenset[str]] = {
    "pull_request": frozenset({"opened", "reopened", "synchronize"}),
    "pull_request_target": frozenset({"opened", "reopened", "synchronize"}),
    "issue_comment": frozenset({"created", "edited", "deleted"}),
    "pull_request_review": frozenset({"submitted", "edited", "dismissed"}),
}
UNVERIFIED_PREREQ_CODES = frozenset(
    {
        "caller_triggers_unobserved",
        "caller_trigger_types_unspecified",
        "caller_permissions_unverified",
        "caller_secrets_unverified",
        "caller_outputs_unobserved",
        "malformed_caller_interface",
        "dynamic_or_unobserved_input_for_change",
    }
)
SAFE_REL_PATH_RE = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9_./-]{0,239}$")
SAFE_GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./-]{0,120}$")
INPUT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$")
TRIGGER_EVENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
EXPR_RE = re.compile(r"\$\{\{.*?\}\}", re.DOTALL)


class CompatibilityCatalogError(ValueError):
    """Raised when a workflow compatibility catalog is malformed or contradictory."""


def _load_sibling(module_name: str, filename: str):
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    script_path = Path(__file__).resolve().parent / filename
    spec = importlib.util.spec_from_file_location(module_name, script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load sibling module {script_path.name}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


RP = _load_sibling("_mv2sa_resolve_policy_for_compat", "resolve-policy.py")
DR = RP.DR
INV = DR.INV


def _typed_equal(a: Any, b: Any) -> bool:
    """Compare values without conflating Python bools with ints (False != 0, True != 1)."""
    return isinstance(a, bool) == isinstance(b, bool) and bool(a == b)


def _add_diff(diffs: list[dict[str, Any]], kind: str, severity: str, detail: str, **extra: Any) -> None:
    diffs.append({"kind": kind, "severity": severity, **extra, "detail": detail})


def _add_uncertainty(items: list[dict[str, Any]], code: str, detail: str, **extra: Any) -> None:
    items.append({"code": code, "detail": detail, **extra})


def _set_outcome(rec: dict[str, Any], compat: str, necessity: str, recommendation: str, completeness: str) -> None:
    rec["compatibility"] = compat
    rec["migration_necessity"] = necessity
    rec["migration_recommendation"] = recommendation
    rec["evidence_completeness"] = completeness


def _require_mapping(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise CompatibilityCatalogError(f"{path} must be a JSON object")
    return value


def _reject_unknown_keys(mapping: dict[str, Any], allowed: frozenset[str], path: str) -> None:
    if any(key not in allowed for key in mapping):
        raise CompatibilityCatalogError(f"{path} contains unsupported key(s)")


def _require_printable(
    value: Any, path: str, *, regex: re.Pattern[str] | None = None, max_len: int = 300
) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > max_len
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        raise CompatibilityCatalogError(f"{path} must be a non-empty printable string")
    if regex is not None and not regex.fullmatch(value):
        raise CompatibilityCatalogError(f"{path} has an invalid format")
    return value


def _require_safe_rel_path(value: Any, path: str) -> str:
    text = _require_printable(value, path, regex=SAFE_REL_PATH_RE, max_len=240)
    parts = text.split("/")
    if text.startswith("/") or "\\" in text or any(p in ("", ".", "..") for p in parts):
        raise CompatibilityCatalogError(f"{path} must be a safe repository-relative path")
    return text


def _require_string_list(
    value: Any, path: str, *, non_empty: bool = False, max_len: int = 300, regex: re.Pattern[str] | None = None
) -> list[str]:
    if not isinstance(value, list):
        raise CompatibilityCatalogError(f"{path} must be a list of strings")
    if non_empty and not value:
        raise CompatibilityCatalogError(f"{path} must be non-empty")
    out: list[str] = []
    seen: set[str] = set()
    for idx, item in enumerate(value):
        token = _require_printable(item, f"{path}[{idx}]", regex=regex, max_len=max_len)
        if token in seen:
            raise CompatibilityCatalogError(f"{path} contains a duplicate entry")
        seen.add(token)
        out.append(token)
    return out


def _validate_applies_when(raw: Any, path: str) -> dict[str, Any]:
    mapping = _require_mapping(raw, path)
    _reject_unknown_keys(mapping, APPLIES_WHEN_KEYS, path)
    if not mapping:
        raise CompatibilityCatalogError(f"{path} must define at least one condition")
    raw_inputs = _require_mapping(mapping.get("inputs"), f"{path}.inputs")
    if not raw_inputs:
        raise CompatibilityCatalogError(f"{path}.inputs must define at least one input matcher")
    normalized_inputs: dict[str, Any] = {}
    for raw_key, raw_expected in raw_inputs.items():
        key = _require_printable(raw_key, f"{path}.inputs key", regex=INPUT_NAME_RE, max_len=100)
        if isinstance(raw_expected, dict):
            _reject_unknown_keys(raw_expected, frozenset({"not"}), f"{path}.inputs[{key}]")
            if "not" not in raw_expected or not isinstance(raw_expected["not"], (bool, int, str)):
                raise CompatibilityCatalogError(f"{path}.inputs[{key}] matcher must define scalar 'not'")
            normalized_inputs[key] = {"not": raw_expected["not"]}
        elif isinstance(raw_expected, (bool, int, str)):
            normalized_inputs[key] = raw_expected
        else:
            raise CompatibilityCatalogError(f"{path}.inputs[{key}] must be a scalar value or {{'not': scalar}}")
    return {"inputs": normalized_inputs}


def _validate_required_triggers(raw: Any, path: str) -> dict[str, list[str]]:
    mapping = _require_mapping(raw, path)
    if not mapping:
        raise CompatibilityCatalogError(f"{path} must define at least one event trigger")
    out: dict[str, list[str]] = {}
    for raw_event, raw_types in mapping.items():
        event = _require_printable(raw_event, f"{path} event", regex=TRIGGER_EVENT_RE, max_len=64)
        types = _require_string_list(raw_types, f"{path}[{event}]", max_len=64, regex=TRIGGER_EVENT_RE)
        out[event] = sorted(types)
    return dict(sorted(out.items()))


def _applies_when_potentially_overlaps(a: dict[str, Any] | None, b: dict[str, Any] | None) -> bool:
    if not a or not b:
        return True
    inputs_a, inputs_b = a.get("inputs") or {}, b.get("inputs") or {}
    for key in set(inputs_a) & set(inputs_b):
        va, vb = inputs_a[key], inputs_b[key]
        if not isinstance(va, dict) and not isinstance(vb, dict) and not _typed_equal(va, vb):
            return False
        if isinstance(va, dict) and not isinstance(vb, dict) and _typed_equal(va.get("not"), vb):
            return False
        if isinstance(vb, dict) and not isinstance(va, dict) and _typed_equal(vb.get("not"), va):
            return False
    return True


def _validate_supported_revisions(raw: Any, path: str) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        raise CompatibilityCatalogError(f"{path} must be a list")
    normalized: list[dict[str, Any]] = []
    for idx, item in enumerate(raw):
        entry_path = f"{path}[{idx}]"
        mapping = _require_mapping(item, entry_path)
        _reject_unknown_keys(mapping, SUPPORTED_REVISION_KEYS, entry_path)
        sha = _require_printable(mapping.get("commit_sha"), f"{entry_path}.commit_sha", regex=INV.SHA_RE, max_len=40)
        status = _require_printable(mapping.get("status"), f"{entry_path}.status", max_len=40)
        if status not in SUPPORTED_STATUSES:
            raise CompatibilityCatalogError(f"{entry_path}.status is not supported")
        entry: dict[str, Any] = {
            "commit_sha": sha,
            "status": status,
            "rationale": _require_printable(mapping.get("rationale"), f"{entry_path}.rationale", max_len=400),
            "evidence": _require_string_list(mapping.get("evidence"), f"{entry_path}.evidence", non_empty=True, max_len=200),
        }
        if "applies_when" in mapping:
            entry["applies_when"] = _validate_applies_when(mapping["applies_when"], f"{entry_path}.applies_when")
        for existing in normalized:
            if existing["commit_sha"] == sha and _applies_when_potentially_overlaps(
                existing.get("applies_when"), entry.get("applies_when")
            ):
                msg = (
                    f"{path} declares contradictory support statuses for the same commit_sha"
                    if existing["status"] != status
                    else f"{path} contains overlapping duplicate supported_revisions entries for the same commit_sha"
                )
                raise CompatibilityCatalogError(msg)
        normalized.append(entry)
    return normalized


def _validate_change_entry(raw: Any, path: str, seen_ids: set[str], seen_shas: set[str]) -> dict[str, Any]:
    mapping = _require_mapping(raw, path)
    _reject_unknown_keys(mapping, CHANGE_KEYS, path)
    change_id = _require_printable(mapping.get("id"), f"{path}.id", regex=DR.TOKEN_RE, max_len=80)
    if change_id in seen_ids:
        raise CompatibilityCatalogError(f"{path}.id duplicates an existing change id")
    seen_ids.add(change_id)

    commit_sha = _require_printable(mapping.get("commit_sha"), f"{path}.commit_sha", regex=INV.SHA_RE, max_len=40)
    if commit_sha in seen_shas:
        raise CompatibilityCatalogError(f"{path}.commit_sha duplicates an existing change for this workflow")
    seen_shas.add(commit_sha)

    impact = _require_printable(mapping.get("impact"), f"{path}.impact", max_len=40)
    if impact not in CHANGE_IMPACTS:
        raise CompatibilityCatalogError(f"{path}.impact is not a supported impact")
    necessity = _require_printable(mapping.get("migration_necessity"), f"{path}.migration_necessity", max_len=40)
    if necessity not in MIGRATION_NECESSITIES:
        raise CompatibilityCatalogError(f"{path}.migration_necessity is not supported")
    older_compat = _require_printable(
        mapping.get("compatibility_of_older_revisions"), f"{path}.compatibility_of_older_revisions", max_len=60
    )
    if older_compat not in OLDER_COMPATIBILITIES:
        raise CompatibilityCatalogError(f"{path}.compatibility_of_older_revisions is not supported")
    if necessity not in IMPACT_ALLOWED_NECESSITY[impact]:
        raise CompatibilityCatalogError(f"{path} has contradictory impact and migration_necessity values")
    if older_compat not in IMPACT_ALLOWED_OLDER_COMPAT[impact]:
        raise CompatibilityCatalogError(f"{path} has contradictory impact and compatibility_of_older_revisions values")

    categories = _require_string_list(mapping.get("categories"), f"{path}.categories", non_empty=True, max_len=40)
    if any(cat not in CHANGE_CATEGORIES for cat in categories):
        raise CompatibilityCatalogError(f"{path}.categories contains an unsupported category")

    out: dict[str, Any] = {
        "id": change_id,
        "commit_sha": commit_sha,
        "summary": _require_printable(mapping.get("summary"), f"{path}.summary", max_len=400),
        "impact": impact,
        "migration_necessity": necessity,
        "compatibility_of_older_revisions": older_compat,
        "categories": sorted(categories),
        "evidence": _require_string_list(mapping.get("evidence"), f"{path}.evidence", non_empty=True, max_len=200),
    }
    if "applies_when" in mapping:
        out["applies_when"] = _validate_applies_when(mapping["applies_when"], f"{path}.applies_when")
    if "required_triggers" in mapping:
        out["required_triggers"] = _validate_required_triggers(mapping["required_triggers"], f"{path}.required_triggers")
    if "prerequisites" in mapping:
        out["prerequisites"] = _require_string_list(mapping["prerequisites"], f"{path}.prerequisites", max_len=300)
    return out


def _validate_workflow_spec(wf_key: str, wf_raw: Any, seen_change_ids: set[str]) -> dict[str, Any]:
    wf_path_label = f"workflows.{wf_key}"
    wf_map = _require_mapping(wf_raw, wf_path_label)
    _reject_unknown_keys(wf_map, WORKFLOW_SPEC_KEYS, wf_path_label)

    rel_path = _require_safe_rel_path(wf_map.get("path"), f"{wf_path_label}.path")
    if Path(rel_path).name != wf_key:
        raise CompatibilityCatalogError(f"{wf_path_label}.path basename must match workflow key")

    deps_raw = wf_map.get("dependencies")
    if not isinstance(deps_raw, list):
        raise CompatibilityCatalogError(f"{wf_path_label}.dependencies must be a list of paths")
    deps: list[str] = []
    seen_deps: set[str] = set()
    for idx, dep in enumerate(deps_raw):
        dep_path = _require_safe_rel_path(dep, f"{wf_path_label}.dependencies[{idx}]")
        if dep_path == rel_path or dep_path in seen_deps:
            raise CompatibilityCatalogError(f"{wf_path_label}.dependencies contains duplicate or self path")
        seen_deps.add(dep_path)
        deps.append(dep_path)

    spec: dict[str, Any] = {
        "path": rel_path,
        "dependencies": sorted(deps),
        "supported_revisions": _validate_supported_revisions(
            wf_map.get("supported_revisions", []), f"{wf_path_label}.supported_revisions"
        ),
        "changes": [],
    }
    if "assessed_through" in wf_map:
        spec["assessed_through"] = _require_printable(
            wf_map["assessed_through"], f"{wf_path_label}.assessed_through", regex=INV.SHA_RE, max_len=40
        )
    raw_changes = wf_map.get("changes", [])
    if not isinstance(raw_changes, list):
        raise CompatibilityCatalogError(f"{wf_path_label}.changes must be a list")
    seen_wf_shas: set[str] = set()
    for idx, change_raw in enumerate(raw_changes):
        spec["changes"].append(
            _validate_change_entry(change_raw, f"{wf_path_label}.changes[{idx}]", seen_change_ids, seen_wf_shas)
        )
    return spec


def validate_compatibility_catalog(raw_catalog: Any) -> dict[str, Any]:
    """Validate a sparse workflow compatibility catalog (fail closed)."""
    mapping = _require_mapping(raw_catalog, "compatibility_catalog")
    _reject_unknown_keys(mapping, COMPATIBILITY_CATALOG_KEYS, "compatibility_catalog")

    version = mapping.get("schema_version")
    if not isinstance(version, int) or isinstance(version, bool) or version != SCHEMA_VERSION:
        raise CompatibilityCatalogError(f"schema_version must be {SCHEMA_VERSION}")

    catalog_id = _require_printable(mapping.get("catalog_id"), "catalog_id", regex=DR.TOKEN_RE, max_len=81)
    owner = _require_printable(mapping.get("owner"), "owner", regex=INV.OWNER_RE, max_len=40)
    source_repo = _require_printable(mapping.get("source_repo"), "source_repo", regex=INV.REPO_SLUG_RE, max_len=140)
    if source_repo.endswith(("/.", "/..")) or "/.." in source_repo:
        raise CompatibilityCatalogError("source_repo contains an unsafe path segment")

    workflows_raw = _require_mapping(mapping.get("workflows"), "workflows")
    seen_change_ids: set[str] = set()
    workflows_out = {
        wf_key: _validate_workflow_spec(wf_key, wf_raw, seen_change_ids)
        for wf_name, wf_raw in workflows_raw.items()
        for wf_key in (_require_printable(wf_name, "workflows key", regex=DR.WORKFLOW_NAME_RE, max_len=130),)
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "catalog_id": catalog_id,
        "owner": owner,
        "source_repo": source_repo,
        "workflows": dict(sorted(workflows_out.items())),
    }


def catalog_digest(catalog: dict[str, Any]) -> str:
    canonical = json.dumps(catalog, sort_keys=True, separators=(",", ":"))
    return f"sha256:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:12]}"


class GitRevisionSource:
    """Strictly read-only local Git revision source using --no-optional-locks."""

    def __init__(self, repo_root: Path | str) -> None:
        self.repo_root = Path(repo_root).resolve()
        self._commit_cache: dict[str, bool] = {}
        self._ancestor_cache: dict[tuple[str, str], bool | None] = {}
        self._blob_cache: dict[tuple[str, str], str | None] = {}
        self._file_cache: dict[tuple[str, str], str | None] = {}
        self._tree_cache: dict[str, str | None] = {}

    def _run_git(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        cmd = ["git", "--no-optional-locks", "-C", str(self.repo_root), *args]
        try:
            return subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return subprocess.CompletedProcess(cmd, 128, "", "git command failed")

    def resolve_rev(self, rev: str) -> str | None:
        if not isinstance(rev, str) or not rev or ".." in rev:
            return None
        if not INV.SHA_RE.fullmatch(rev) and not SAFE_GIT_REF_RE.fullmatch(rev):
            return None
        proc = self._run_git(["rev-parse", "--verify", "--quiet", "--end-of-options", f"{rev}^{{commit}}"])
        sha = proc.stdout.strip().lower() if proc.returncode == 0 else ""
        return sha if INV.SHA_RE.fullmatch(sha) else None

    def has_commit(self, sha: str) -> bool:
        if not isinstance(sha, str) or not INV.SHA_RE.fullmatch(sha):
            return False
        if sha not in self._commit_cache:
            proc = self._run_git(["cat-file", "-t", sha])
            self._commit_cache[sha] = proc.returncode == 0 and proc.stdout.strip() == "commit"
        return self._commit_cache[sha]

    def is_ancestor(self, older_sha: str, newer_sha: str) -> bool | None:
        if not (self.has_commit(older_sha) and self.has_commit(newer_sha)):
            return False
        if older_sha == newer_sha:
            return True
        key = (older_sha, newer_sha)
        if key not in self._ancestor_cache:
            proc = self._run_git(["merge-base", "--is-ancestor", older_sha, newer_sha])
            if proc.returncode == 0:
                self._ancestor_cache[key] = True
            elif proc.returncode == 1:
                self._ancestor_cache[key] = False
            else:
                self._ancestor_cache[key] = None
        return self._ancestor_cache[key]

    def get_tree_sha(self, sha: str) -> str | None:
        if not self.has_commit(sha):
            return None
        if sha not in self._tree_cache:
            proc = self._run_git(["rev-parse", "--verify", "--quiet", f"{sha}^{{tree}}"])
            val = proc.stdout.strip().lower() if proc.returncode == 0 else ""
            self._tree_cache[sha] = val if INV.SHA_RE.fullmatch(val) else None
        return self._tree_cache[sha]

    def get_blob_sha(self, sha: str, rel_path: str) -> str | None:
        if not self.has_commit(sha):
            return None
        _require_safe_rel_path(rel_path, "rel_path")
        key = (sha, rel_path)
        if key not in self._blob_cache:
            proc = self._run_git(["rev-parse", "--verify", "--quiet", f"{sha}:{rel_path}"])
            val = proc.stdout.strip().lower() if proc.returncode == 0 else ""
            self._blob_cache[key] = val if INV.SHA_RE.fullmatch(val) else None
        return self._blob_cache[key]

    def get_file_text(self, sha: str, rel_path: str) -> str | None:
        if not self.has_commit(sha):
            return None
        _require_safe_rel_path(rel_path, "rel_path")
        key = (sha, rel_path)
        if key not in self._file_cache:
            proc = self._run_git(["show", f"{sha}:{rel_path}"])
            self._file_cache[key] = proc.stdout if proc.returncode == 0 else None
        return self._file_cache[key]

    def is_shallow(self) -> bool:
        proc = self._run_git(["rev-parse", "--is-shallow-repository"])
        return proc.returncode == 0 and proc.stdout.strip().lower() == "true"

    def list_touching_commits(self, base_sha: str, target_sha: str, paths: list[str]) -> list[str] | None:
        if not (self.has_commit(base_sha) and self.has_commit(target_sha)) or not paths:
            return None
        safe_paths = [_require_safe_rel_path(p, "path") for p in paths]
        proc = self._run_git(["log", "--reverse", "--format=%H", f"{base_sha}..{target_sha}", "--", *safe_paths])
        if proc.returncode != 0:
            return None
        return [line.strip().lower() for line in proc.stdout.splitlines() if INV.SHA_RE.fullmatch(line.strip().lower())]

    def latest_touching_commit(self, target_sha: str, paths: list[str]) -> str | None:
        if not self.has_commit(target_sha) or not paths:
            return None
        safe_paths = [_require_safe_rel_path(p, "path") for p in paths]
        proc = self._run_git(["log", "-n", "1", "--format=%H", target_sha, "--", *safe_paths])
        sha = proc.stdout.strip().lower() if proc.returncode == 0 else ""
        return sha if INV.SHA_RE.fullmatch(sha) else None

    def list_all_touching_commits(self, target_sha: str, paths: list[str]) -> list[str] | None:
        if not self.has_commit(target_sha) or not paths:
            return None
        safe_paths = [_require_safe_rel_path(p, "path") for p in paths]
        proc = self._run_git(["log", "--reverse", "--format=%H", target_sha, "--", *safe_paths])
        if proc.returncode != 0:
            return None
        return [line.strip().lower() for line in proc.stdout.splitlines() if INV.SHA_RE.fullmatch(line.strip().lower())]


class SnapshotRevisionSource:
    """Offline revision source backed by a deterministic JSON commit DAG snapshot."""

    def __init__(self, snapshot: dict[str, Any]) -> None:
        if not isinstance(snapshot, dict):
            raise ValueError("revision snapshot must be a JSON object")
        version = snapshot.get("schema_version")
        if not isinstance(version, int) or isinstance(version, bool) or version != SCHEMA_VERSION:
            raise ValueError(f"revision snapshot schema_version must be {SCHEMA_VERSION}")
        raw_commits = snapshot.get("commits")
        if not isinstance(raw_commits, dict):
            raise ValueError("revision snapshot commits must be a JSON object")
        self._commits: dict[str, dict[str, Any]] = {}
        for sha, entry in raw_commits.items():
            if not isinstance(sha, str) or not INV.SHA_RE.fullmatch(sha) or not isinstance(entry, dict):
                raise ValueError("revision snapshot contains invalid commit entry")
            parents = entry.get("parents", [])
            files = entry.get("files", {})
            if not isinstance(parents, list) or any(not isinstance(p, str) or not INV.SHA_RE.fullmatch(p) for p in parents):
                raise ValueError("revision snapshot parents must be a list of commit SHAs")
            if not isinstance(files, dict):
                raise ValueError("revision snapshot files must be a JSON object")
            self._commits[sha] = {"parents": list(parents), "tree_sha": entry.get("tree_sha"), "files": files}
        for sha, entry in self._commits.items():
            for parent in entry["parents"]:
                if parent not in self._commits:
                    raise ValueError(f"revision snapshot commit {sha[:12]} references dangling parent {parent[:12]}")
        raw_refs = snapshot.get("refs", {})
        self._refs: dict[str, str] = {
            name: target
            for name, target in (raw_refs.items() if isinstance(raw_refs, dict) else ())
            if isinstance(name, str) and isinstance(target, str) and INV.SHA_RE.fullmatch(target)
        }

    def resolve_rev(self, rev: str) -> str | None:
        if not isinstance(rev, str) or not rev:
            return None
        if rev in self._commits:
            return rev
        mapped = self._refs.get(rev)
        return mapped if (mapped and mapped in self._commits) else None

    def has_commit(self, sha: str) -> bool:
        return isinstance(sha, str) and sha in self._commits

    def _ancestors(self, sha: str) -> set[str]:
        seen: set[str] = set()
        stack = [sha]
        while stack:
            cur = stack.pop()
            if cur in seen or cur not in self._commits:
                continue
            seen.add(cur)
            stack.extend(self._commits[cur]["parents"])
        return seen

    def is_ancestor(self, older_sha: str, newer_sha: str) -> bool:
        return self.has_commit(older_sha) and self.has_commit(newer_sha) and older_sha in self._ancestors(newer_sha)

    def _file_blob_and_text(self, sha: str, rel_path: str) -> tuple[str | None, str | None]:
        commit = self._commits.get(sha)
        raw = commit["files"].get(rel_path) if commit else None
        if isinstance(raw, str):
            return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40], raw
        if isinstance(raw, dict):
            content = raw.get("content") if isinstance(raw.get("content"), str) else None
            blob = raw.get("blob_sha") if isinstance(raw.get("blob_sha"), str) else None
            if blob is None and content is not None:
                blob = hashlib.sha256(content.encode("utf-8")).hexdigest()[:40]
            return blob, content
        return None, None

    def get_tree_sha(self, sha: str) -> str | None:
        commit = self._commits.get(sha)
        if not commit:
            return None
        if isinstance(commit.get("tree_sha"), str) and commit["tree_sha"]:
            return commit["tree_sha"]
        parts = [f"{path}:{self._file_blob_and_text(sha, path)[0]}" for path in sorted(commit["files"])]
        return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()[:40]

    def get_blob_sha(self, sha: str, rel_path: str) -> str | None:
        return self._file_blob_and_text(sha, rel_path)[0]

    def get_file_text(self, sha: str, rel_path: str) -> str | None:
        return self._file_blob_and_text(sha, rel_path)[1]

    def _commit_touched_paths(self, sha: str, paths: list[str]) -> bool:
        commit = self._commits.get(sha)
        if not commit:
            return False
        known_parents = [p for p in commit["parents"] if p in self._commits]
        if not known_parents:
            return any(self.get_blob_sha(sha, p) is not None for p in paths)
        return any(
            all(self.get_blob_sha(sha, path) != self.get_blob_sha(parent, path) for parent in known_parents)
            for path in paths
        )

    def _topo_ancestors_oldest_first(self, target_sha: str, stop_set: set[str]) -> list[str]:
        order: list[str] = []
        visited: set[str] = set()
        stack: list[tuple[str, bool]] = [(target_sha, False)]
        while stack:
            node, expanded = stack.pop()
            if expanded:
                order.append(node)
                continue
            if node in visited or node in stop_set or node not in self._commits:
                continue
            visited.add(node)
            stack.append((node, True))
            for parent in reversed(self._commits[node]["parents"]):
                if parent not in visited and parent not in stop_set:
                    stack.append((parent, False))
        return order

    def list_touching_commits(self, base_sha: str, target_sha: str, paths: list[str]) -> list[str] | None:
        if not (self.has_commit(base_sha) and self.has_commit(target_sha)) or not paths:
            return None
        ordered = self._topo_ancestors_oldest_first(target_sha, self._ancestors(base_sha))
        return [sha for sha in ordered if self._commit_touched_paths(sha, paths)]

    def latest_touching_commit(self, target_sha: str, paths: list[str]) -> str | None:
        if not self.has_commit(target_sha) or not paths:
            return None
        for sha in reversed(self._topo_ancestors_oldest_first(target_sha, set())):
            if self._commit_touched_paths(sha, paths):
                return sha
        return None

    def list_all_touching_commits(self, target_sha: str, paths: list[str]) -> list[str] | None:
        if not self.has_commit(target_sha) or not paths:
            return None
        return [sha for sha in self._topo_ancestors_oldest_first(target_sha, set()) if self._commit_touched_paths(sha, paths)]


def _extract_permission_ceiling(doc: dict[str, Any]) -> dict[str, Any]:
    scopes: dict[str, int] = {}
    shorthand: str | None = None

    def _merge(raw: Any) -> None:
        nonlocal shorthand
        if isinstance(raw, str):
            token = raw.strip().lower()
            if token == "write-all" or (token == "read-all" and shorthand != "write-all"):
                shorthand = token
        elif isinstance(raw, dict):
            for k, v in raw.items():
                if isinstance(k, str) and isinstance(v, str):
                    lvl = PERM_LEVELS.get(v.strip().lower())
                    if lvl is not None:
                        scopes[k.strip().lower()] = max(scopes.get(k.strip().lower(), 0), lvl)

    if "permissions" in doc:
        _merge(doc.get("permissions"))
    for job in (doc.get("jobs") or {}).values() if isinstance(doc.get("jobs"), dict) else ():
        if isinstance(job, dict) and "permissions" in job:
            _merge(job.get("permissions"))
    inv_levels = {1: "read", 2: "write"}
    return {"shorthand": shorthand, "scopes": {k: inv_levels[v] for k, v in sorted(scopes.items()) if v > 0}}


def _extract_job_environments(doc: dict[str, Any]) -> list[dict[str, Any]]:
    seen: set[tuple[str, bool]] = set()
    envs: list[dict[str, Any]] = []
    for job in (doc.get("jobs") or {}).values() if isinstance(doc.get("jobs"), dict) else ():
        if not isinstance(job, dict) or "environment" not in job:
            continue
        raw_env = job.get("environment")
        name = (
            raw_env.strip()
            if isinstance(raw_env, str) and raw_env.strip()
            else (
                raw_env["name"].strip()
                if isinstance(raw_env, dict) and isinstance(raw_env.get("name"), str) and raw_env["name"].strip()
                else None
            )
        )
        if name:
            key = (name, bool(EXPR_RE.search(name)))
            if key not in seen:
                seen.add(key)
                envs.append({"name": key[0], "conditional": key[1]})
    envs.sort(key=lambda e: (e["conditional"], e["name"]))
    return envs


def parse_reusable_workflow_contract(yaml_text: str) -> dict[str, Any] | None:
    """Parse on.workflow_call inputs, secrets, outputs, permissions, and environments."""
    try:
        doc = yaml.safe_load(yaml_text)
    except (yaml.YAMLError, ValueError, OverflowError):
        return None
    if not isinstance(doc, dict):
        return None
    on_block = doc["on"] if "on" in doc else doc.get(True)
    if isinstance(on_block, str):
        if on_block.strip() != "workflow_call":
            return None
        wc_block: dict[str, Any] = {}
    elif isinstance(on_block, list):
        if "workflow_call" not in [item.strip() for item in on_block if isinstance(item, str)]:
            return None
        wc_block = {}
    elif isinstance(on_block, dict) and "workflow_call" in on_block:
        raw_wc = on_block.get("workflow_call")
        if raw_wc is not None and not isinstance(raw_wc, dict):
            return None
        wc_block = raw_wc if isinstance(raw_wc, dict) else {}
    else:
        return None

    inputs_out: dict[str, dict[str, Any]] = {}
    for name, spec in sorted((wc_block.get("inputs") or {}).items(), key=lambda x: str(x[0])) if isinstance(wc_block.get("inputs"), dict) else ():
        if isinstance(name, str) and name:
            spec_map = spec if isinstance(spec, dict) else {}
            req = bool(spec_map.get("required", False))
            in_type = str(spec_map.get("type") or "string").strip().lower()
            has_explicit = "default" in spec_map
            explicit_default = spec_map.get("default") if has_explicit else None
            if has_explicit and explicit_default is not None:
                has_eff = True
                eff_default = explicit_default
            elif not req and in_type in IMPLICIT_INPUT_DEFAULTS:
                has_eff = True
                eff_default = IMPLICIT_INPUT_DEFAULTS[in_type]
            else:
                has_eff = False
                eff_default = None
            inputs_out[name] = {
                "required": req,
                "type": in_type,
                "has_default": has_explicit,
                "default": explicit_default,
                "has_effective_default": has_eff,
                "effective_default": eff_default,
            }

    secrets_out = {
        name: {"required": bool((spec if isinstance(spec, dict) else {}).get("required", False))}
        for name, spec in (
            sorted((wc_block.get("secrets") or {}).items(), key=lambda x: str(x[0]))
            if isinstance(wc_block.get("secrets"), dict)
            else ()
        )
        if isinstance(name, str) and name
    }
    raw_outputs = wc_block.get("outputs")
    outputs_out = sorted(str(k) for k in raw_outputs if isinstance(k, str) and k) if isinstance(raw_outputs, dict) else []
    return {
        "inputs": inputs_out,
        "secrets": secrets_out,
        "outputs": outputs_out,
        "permissions": _extract_permission_ceiling(doc),
        "environments": _extract_job_environments(doc),
    }


def _literal_compatible_with_type(value: Any, expected_type: str) -> bool:
    if value is None:
        return expected_type == "string"
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return isinstance(value, (str, int, float, bool))


def _coerce_input_value(value: Any, expected_type: str | None) -> Any:
    if expected_type == "boolean":
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.strip().lower() in ("true", "false"):
            return value.strip().lower() == "true"
    if expected_type == "number":
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return value
        if isinstance(value, str):
            try:
                return int(value.strip())
            except ValueError:
                pass
    return value


def _resolve_effective_caller_input(
    input_name: str,
    caller_interface: dict[str, Any] | None,
    pinned_contract: dict[str, Any] | None,
    target_contract: dict[str, Any] | None,
) -> tuple[bool, Any]:
    if not isinstance(caller_interface, dict) or not isinstance(caller_interface.get("with"), dict):
        return False, None
    caller_with = caller_interface["with"]
    input_type = next(
        (c["inputs"][input_name]["type"] for c in (pinned_contract, target_contract) if c and input_name in c["inputs"]),
        None,
    )
    if input_name in caller_with:
        entry = caller_with[input_name]
        if isinstance(entry, dict) and entry.get("kind") == "literal":
            return True, _coerce_input_value(entry.get("value"), input_type)
        return False, None
    for contract in (pinned_contract, target_contract):
        if contract and input_name in contract["inputs"]:
            spec = contract["inputs"][input_name]
            if not spec.get("has_effective_default"):
                continue
            raw_default = spec.get("effective_default")
            if isinstance(raw_default, str) and EXPR_RE.search(raw_default):
                return False, None
            return True, _coerce_input_value(raw_default, input_type)
    return False, None


def _evaluate_applies_when(
    applies_when: dict[str, Any] | None,
    caller_interface: dict[str, Any] | None,
    pinned_contract: dict[str, Any] | None,
    target_contract: dict[str, Any] | None,
) -> str:
    if not applies_when:
        return "matched"
    has_unknown = False
    for input_name, matcher in (applies_when.get("inputs") or {}).items():
        known, actual = _resolve_effective_caller_input(input_name, caller_interface, pinned_contract, target_contract)
        if not known:
            has_unknown = True
            continue
        if isinstance(matcher, dict):
            if _typed_equal(actual, matcher.get("not")):
                return "not_matched"
        elif not _typed_equal(actual, matcher):
            return "not_matched"
    return "unknown" if has_unknown else "matched"


def _validate_caller_with(raw_with: Any, uncertainty: list[dict[str, Any]]) -> dict[str, Any] | None:
    if raw_with is None:
        return None
    if not isinstance(raw_with, dict):
        _add_uncertainty(uncertainty, "malformed_caller_interface", "caller_interface.with must be a JSON object.")
        return None
    out: dict[str, Any] = {}
    malformed = False
    for key, entry in raw_with.items():
        if not isinstance(key, str) or not key:
            malformed = True
            continue
        if not isinstance(entry, dict):
            out[key] = {"kind": "malformed"}
            malformed = True
            continue
        kind = entry.get("kind")
        if kind == "literal" and "value" in entry:
            val = entry["value"]
            if val is None or isinstance(val, (bool, int, str)) or (isinstance(val, float) and math.isfinite(val)):
                out[key] = {"kind": "literal", "value": val}
            else:
                out[key] = {"kind": "malformed"}
                malformed = True
        elif kind == "expression" and isinstance(entry.get("expression"), str):
            out[key] = {"kind": "expression", "expression": entry["expression"]}
        elif kind == "redacted_literal":
            out[key] = {"kind": "redacted_literal"}
        elif kind == "complex":
            out[key] = {"kind": "complex"}
        else:
            out[key] = {"kind": "malformed"}
            malformed = True
    if malformed:
        _add_uncertainty(uncertainty, "malformed_caller_interface", "caller_interface.with contains malformed input entries.")
    return out


def _validate_caller_secrets(raw_secrets: Any, uncertainty: list[dict[str, Any]]) -> dict[str, Any] | None:
    if raw_secrets is None:
        return None
    if not isinstance(raw_secrets, dict):
        _add_uncertainty(uncertainty, "malformed_caller_interface", "caller_interface.secrets must be a JSON object.")
        return {"mode": "unknown"}
    mode = raw_secrets.get("mode")
    if mode in ("inherit", "unknown"):
        return {"mode": mode}
    if mode in ("explicit", "none"):
        names = raw_secrets.get("names", [] if mode == "none" else None)
        if isinstance(names, list) and all(isinstance(n, str) and n for n in names):
            return {"mode": mode, "names": list(names)}
    _add_uncertainty(uncertainty, "malformed_caller_interface", "caller_interface.secrets has an invalid shape.")
    return {"mode": "unknown"}


def _validate_caller_permissions(raw_perms: Any, uncertainty: list[dict[str, Any]]) -> dict[str, Any] | None:
    if raw_perms is None:
        return None
    if not isinstance(raw_perms, dict):
        _add_uncertainty(uncertainty, "malformed_caller_interface", "caller_interface.permissions must be a JSON object.")
        return {"mode": "unknown"}
    mode = raw_perms.get("mode")
    if mode in ("default", "read-all", "write-all", "unknown"):
        return {"mode": mode}
    if mode == "explicit":
        scopes = raw_perms.get("scopes")
        if isinstance(scopes, dict) and all(
            isinstance(k, str) and k and isinstance(v, str) and v.strip().lower() in PERM_LEVELS
            for k, v in scopes.items()
        ):
            return {"mode": "explicit", "scopes": {k.strip().lower(): v.strip().lower() for k, v in scopes.items()}}
    _add_uncertainty(uncertainty, "malformed_caller_interface", "caller_interface.permissions has an invalid shape.")
    return {"mode": "unknown"}


def _validate_caller_triggers(raw_triggers: Any, uncertainty: list[dict[str, Any]]) -> dict[str, list[str]] | None:
    if raw_triggers is None:
        return None
    if not isinstance(raw_triggers, dict):
        _add_uncertainty(uncertainty, "malformed_caller_interface", "caller_interface.triggers must be a JSON object.")
        return None
    out: dict[str, list[str]] = {}
    for ev, types in raw_triggers.items():
        if not isinstance(ev, str) or not ev or not isinstance(types, list) or not all(isinstance(t, str) and t for t in types):
            _add_uncertainty(uncertainty, "malformed_caller_interface", "caller_interface.triggers contains invalid event or type entries.")
            return None
        out[ev] = list(types)
    return out


def _validate_caller_outputs(raw_outputs: Any, present: bool, uncertainty: list[dict[str, Any]]) -> list[str] | None:
    if not present:
        return None
    if isinstance(raw_outputs, list) and all(isinstance(item, str) and item for item in raw_outputs):
        return list(raw_outputs)
    _add_uncertainty(uncertainty, "malformed_caller_interface", "caller_interface.referenced_outputs must be a list of strings.")
    return None


def _validate_caller_interface(raw: Any, uncertainty: list[dict[str, Any]]) -> dict[str, Any] | None:
    if raw is None:
        _add_uncertainty(uncertainty, "caller_interface_unobserved", "Inventory snapshot does not include caller_interface metadata (with/secrets/permissions/triggers).")
        return None
    if not isinstance(raw, dict):
        _add_uncertainty(uncertainty, "malformed_caller_interface", "caller_interface must be a JSON object.")
        return None
    return {
        "with": _validate_caller_with(raw.get("with"), uncertainty),
        "secrets": _validate_caller_secrets(raw.get("secrets"), uncertainty),
        "permissions": _validate_caller_permissions(raw.get("permissions"), uncertainty),
        "triggers": _validate_caller_triggers(raw.get("triggers"), uncertainty),
        "referenced_outputs": _validate_caller_outputs(raw.get("referenced_outputs"), "referenced_outputs" in raw, uncertainty),
    }


def _diff_observed_caller_inputs(
    caller_with: dict[str, Any],
    pinned_inputs: dict[str, dict[str, Any]],
    target_inputs: dict[str, dict[str, Any]],
    diffs: list[dict[str, Any]],
    prereqs: list[str],
) -> None:
    for name, entry in sorted(caller_with.items()):
        if name not in target_inputs:
            _add_diff(diffs, "removed_input_used_by_caller", "breaking", f"Caller passes input '{name}', which is not declared in target workflow_call.inputs.", input=name)
            prereqs.append(f"Remove or rename caller input '{name}' before migrating.")
            continue
        target_type = target_inputs[name]["type"]
        kind = entry.get("kind") if isinstance(entry, dict) else "malformed"
        if kind == "malformed":
            _add_diff(diffs, "malformed_caller_input", "unverified_breaking", f"Caller observation for input '{name}' is malformed.", input=name)
            prereqs.append(f"Verify caller input '{name}' matches target type '{target_type}'.")
        elif kind == "redacted_literal":
            if target_type != "string":
                _add_diff(diffs, "redacted_caller_input_type_unverified", "unverified_breaking", f"Caller literal for '{name}' was redacted or truncated; cannot confirm compatibility with target type '{target_type}'.", input=name, expected_type=target_type)
                prereqs.append(f"Verify caller input '{name}' matches target type '{target_type}'.")
        elif kind == "literal" and not _literal_compatible_with_type(entry.get("value"), target_type):
            _add_diff(diffs, "input_type_incompatible", "breaking", f"Caller literal for '{name}' is incompatible with target type '{target_type}'.", input=name, expected_type=target_type)
            prereqs.append(f"Update caller input '{name}' to match target type '{target_type}'.")
        elif kind == "complex":
            _add_diff(diffs, "input_type_incompatible", "breaking", f"Caller passes non-scalar value for '{name}' (expected '{target_type}').", input=name, expected_type=target_type)
            prereqs.append(f"Update caller input '{name}' to a scalar value of type '{target_type}'.")
        elif kind == "expression" and name in pinned_inputs and pinned_inputs[name]["type"] != target_type:
            p_type = pinned_inputs[name]["type"]
            _add_diff(diffs, "input_type_changed_with_expression", "review", f"Input '{name}' type changed ({p_type} -> {target_type}) and caller uses an expression.", input=name, pinned_type=p_type, target_type=target_type)
            prereqs.append(f"Verify expression passed to '{name}' produces type '{target_type}'.")

    for name, spec in sorted(target_inputs.items()):
        if spec["required"] and name not in caller_with:
            _add_diff(diffs, "missing_required_input", "breaking", f"Target workflow requires input '{name}' ({spec['type']}), which caller omits.", input=name, expected_type=spec["type"])
            prereqs.append(f"Add required caller input '{name}' ({spec['type']}).")


def _diff_unobserved_workflow_inputs(
    pinned_inputs: dict[str, dict[str, Any]],
    target_inputs: dict[str, dict[str, Any]],
    diffs: list[dict[str, Any]],
    prereqs: list[str],
) -> None:
    for name in sorted(set(pinned_inputs) - set(target_inputs)):
        _add_diff(diffs, "workflow_input_removed", "unverified_breaking", f"Target workflow removed input '{name}' (caller with-map unobserved).", input=name)
        prereqs.append(f"Verify caller does not pass removed input '{name}'.")
    for name, spec in sorted(target_inputs.items()):
        if spec["required"] and (name not in pinned_inputs or not pinned_inputs[name]["required"]):
            _add_diff(diffs, "workflow_input_newly_required", "unverified_breaking", f"Target workflow newly requires input '{name}' (caller with-map unobserved).", input=name, expected_type=spec["type"])
            prereqs.append(f"Verify caller passes newly required input '{name}' ({spec['type']}).")
        elif name in pinned_inputs and pinned_inputs[name]["type"] != spec["type"]:
            p_type = pinned_inputs[name]["type"]
            _add_diff(diffs, "workflow_input_type_changed", "unverified_breaking", f"Target workflow changed input '{name}' type ({p_type} -> {spec['type']}).", input=name, pinned_type=p_type, target_type=spec["type"])


def _diff_inputs(
    pinned_contract: dict[str, Any] | None,
    target_contract: dict[str, Any],
    caller_interface: dict[str, Any] | None,
    diffs: list[dict[str, Any]],
    prereqs: list[str],
) -> None:
    target_inputs = target_contract["inputs"]
    pinned_inputs = pinned_contract["inputs"] if pinned_contract else {}
    caller_with = caller_interface["with"] if isinstance(caller_interface, dict) and isinstance(caller_interface.get("with"), dict) else None

    if caller_with is not None:
        _diff_observed_caller_inputs(caller_with, pinned_inputs, target_inputs, diffs, prereqs)
    elif pinned_contract is not None:
        _diff_unobserved_workflow_inputs(pinned_inputs, target_inputs, diffs, prereqs)

    if pinned_contract is None:
        return
    for name in sorted(set(pinned_inputs) & set(target_inputs)):
        p_spec, t_spec = pinned_inputs[name], target_inputs[name]
        p_has = p_spec.get("has_effective_default", p_spec["has_default"])
        t_has = t_spec.get("has_effective_default", t_spec["has_default"])
        p_def = p_spec.get("effective_default") if p_has else None
        t_def = t_spec.get("effective_default") if t_has else None
        if p_has == t_has and _typed_equal(p_def, t_def):
            continue
        if caller_with is not None and name in caller_with:
            _add_diff(diffs, "default_value_changed_overridden_by_caller", "informational", f"Default for '{name}' changed, but caller explicitly overrides it.", input=name, pinned_default=p_def, target_default=t_def)
        else:
            _add_diff(diffs, "default_value_changed_for_omitted_input", "review", f"Default for omitted input '{name}' changed from {p_def!r} to {t_def!r}.", input=name, pinned_default=p_def, target_default=t_def)


def _diff_unobserved_secrets(
    pinned_secrets: dict[str, dict[str, Any]],
    target_secrets: dict[str, dict[str, Any]],
    diffs: list[dict[str, Any]],
    prereqs: list[str],
) -> None:
    for name, spec in sorted(target_secrets.items()):
        if spec["required"] and (name not in pinned_secrets or not pinned_secrets[name]["required"]):
            _add_diff(diffs, "workflow_secret_newly_required", "unverified_breaking", f"Target workflow newly requires secret '{name}' (caller secrets unverified).", secret=name)
            prereqs.append(f"Verify caller passes newly required secret '{name}'.")
    for name in sorted(set(pinned_secrets) - set(target_secrets)):
        _add_diff(diffs, "workflow_secret_removed", "unverified_breaking", f"Target workflow removed secret '{name}' (caller secrets unverified).", secret=name)
        prereqs.append(f"Verify caller does not explicitly pass removed secret '{name}'.")


def _diff_secrets(
    pinned_contract: dict[str, Any] | None,
    target_contract: dict[str, Any],
    caller_interface: dict[str, Any] | None,
    diffs: list[dict[str, Any]],
    prereqs: list[str],
    uncertainty: list[dict[str, Any]],
) -> None:
    target_secrets = target_contract["secrets"]
    pinned_secrets = pinned_contract["secrets"] if pinned_contract else {}
    caller_secrets = caller_interface.get("secrets") if isinstance(caller_interface, dict) and isinstance(caller_interface.get("secrets"), dict) else None

    if caller_secrets is not None:
        mode = caller_secrets.get("mode")
        if mode == "inherit":
            for name, spec in sorted(target_secrets.items()):
                newly_req = pinned_contract is None or name not in pinned_secrets or not pinned_secrets[name]["required"]
                if spec["required"] and newly_req:
                    _add_diff(diffs, "newly_required_secret_inherited", "unverified_breaking", f"Target workflow requires secret '{name}'; secrets: inherit does not prove it is configured.", secret=name)
                    prereqs.append(f"Verify required secret '{name}' is configured in caller repository or environment (forwarded via secrets: inherit).")
            return
        if mode == "unknown":
            _add_uncertainty(uncertainty, "caller_secrets_unverified", "Caller secrets mapping could not be parsed.")
            if pinned_contract is not None:
                _diff_unobserved_secrets(pinned_secrets, target_secrets, diffs, prereqs)
            return
        passed = set(caller_secrets.get("names") or [])
        for name, spec in sorted(target_secrets.items()):
            if spec["required"] and name not in passed:
                _add_diff(diffs, "missing_required_secret", "breaking", f"Target workflow requires secret '{name}', which caller does not pass.", secret=name)
                prereqs.append(f"Configure and pass required secret '{name}' (or use secrets: inherit where appropriate).")
        for name in sorted(passed - set(target_secrets)):
            _add_diff(diffs, "removed_secret_passed_by_caller", "breaking", f"Caller passes secret '{name}', which is not declared in target workflow_call.secrets.", secret=name)
            prereqs.append(f"Remove undeclared secret '{name}' from caller workflow.")
    elif pinned_contract is not None:
        _diff_unobserved_secrets(pinned_secrets, target_secrets, diffs, prereqs)


def _diff_unobserved_permissions(
    pinned_contract: dict[str, Any] | None,
    req_scopes: dict[str, str],
    req_shorthand: str | None,
    diffs: list[dict[str, Any]],
    prereqs: list[str],
) -> None:
    if pinned_contract is None:
        return
    pinned_scopes = pinned_contract["permissions"].get("scopes") or {}
    increased = [
        f"{scope}:{lvl}"
        for scope, lvl in sorted(req_scopes.items())
        if PERM_LEVELS.get(lvl, 0) > PERM_LEVELS.get(pinned_scopes.get(scope, "none"), 0)
    ]
    if req_shorthand and req_shorthand != pinned_contract["permissions"].get("shorthand"):
        increased.append(req_shorthand)
    if increased:
        _add_diff(diffs, "workflow_permissions_increased", "unverified_breaking", f"Target workflow requires broader permissions ({', '.join(increased)}); caller permissions unverified.", increased_scopes=increased)
        prereqs.append(f"Verify caller permissions grant: {', '.join(increased)}.")


def _diff_permissions(
    pinned_contract: dict[str, Any] | None,
    target_contract: dict[str, Any],
    caller_interface: dict[str, Any] | None,
    default_workflow_permissions: Any,
    diffs: list[dict[str, Any]],
    prereqs: list[str],
    uncertainty: list[dict[str, Any]],
) -> None:
    target_perms = target_contract["permissions"]
    req_scopes: dict[str, str] = target_perms.get("scopes") or {}
    req_shorthand = target_perms.get("shorthand")
    caller_perms = caller_interface.get("permissions") if isinstance(caller_interface, dict) and isinstance(caller_interface.get("permissions"), dict) else None

    if caller_perms is None:
        _diff_unobserved_permissions(pinned_contract, req_scopes, req_shorthand, diffs, prereqs)
        return

    mode = caller_perms.get("mode")
    write_needed = [s for s, lvl in sorted(req_scopes.items()) if lvl == "write"]
    if mode == "write-all":
        return
    if mode == "read-all":
        if req_shorthand == "write-all" or write_needed:
            missing = [f"{s}:write" for s in write_needed] or ["write-all"]
            _add_diff(diffs, "insufficient_permissions", "breaking", "Caller declares read-all permissions, but target workflow requires write access.", missing_scopes=missing)
            prereqs.append(f"Grant write permissions in caller workflow: {', '.join(missing)}.")
        return
    if mode == "explicit":
        granted = caller_perms.get("scopes") or {}
        missing = [f"{s}:{lvl}" for s, lvl in sorted(req_scopes.items()) if PERM_LEVELS.get(granted.get(s, "none"), 0) < PERM_LEVELS.get(lvl, 0)]
        if req_shorthand in ("read-all", "write-all"):
            missing.append(req_shorthand)
        if missing:
            _add_diff(diffs, "insufficient_permissions", "breaking", f"Caller explicit permissions lack required target scope(s): {', '.join(missing)}.", missing_scopes=missing)
            prereqs.append(f"Update caller permissions to grant: {', '.join(missing)}.")
        return
    if mode == "default":
        if default_workflow_permissions == "write":
            return
        if default_workflow_permissions == "read":
            missing = [
                f"{s}:{lvl}"
                for s, lvl in sorted(req_scopes.items())
                if lvl == "write" or (lvl == "read" and s not in RESTRICTED_DEFAULT_READ_SCOPES)
            ]
            if req_shorthand in ("read-all", "write-all"):
                missing.append(req_shorthand)
            if missing:
                _add_diff(diffs, "insufficient_permissions", "breaking", f"Caller omits permissions while restricted default_workflow_permissions (contents:read, packages:read) lacks: {', '.join(missing)}.", missing_scopes=missing)
                prereqs.append(f"Declare explicit caller permissions granting: {', '.join(missing)}.")
            return
        if req_scopes or req_shorthand:
            _add_uncertainty(uncertainty, "caller_permissions_unverified", "Caller omits permissions and repository default_workflow_permissions is unknown.")
            _diff_unobserved_permissions(pinned_contract, req_scopes, req_shorthand, diffs, prereqs)
        return
    _add_uncertainty(uncertainty, "caller_permissions_unverified", "Caller permissions declaration could not be parsed.")
    _diff_unobserved_permissions(pinned_contract, req_scopes, req_shorthand, diffs, prereqs)


def _diff_outputs_and_environments(
    pinned_contract: dict[str, Any] | None,
    target_contract: dict[str, Any],
    caller_interface: dict[str, Any] | None,
    diffs: list[dict[str, Any]],
    prereqs: list[str],
    uncertainty: list[dict[str, Any]],
) -> None:
    target_outputs = set(target_contract["outputs"])
    ref_outputs = caller_interface.get("referenced_outputs") if isinstance(caller_interface, dict) and isinstance(caller_interface.get("referenced_outputs"), list) else None
    if ref_outputs is not None:
        for out_name in sorted(set(ref_outputs) - target_outputs):
            _add_diff(diffs, "removed_output_referenced_by_caller", "breaking", f"Caller references output '{out_name}', which is absent in target workflow_call.outputs.", output=out_name)
            prereqs.append(f"Update downstream caller jobs that reference removed output '{out_name}'.")
    else:
        if caller_interface is not None and (pinned_contract is None or target_outputs or pinned_contract["outputs"]):
            _add_uncertainty(uncertainty, "caller_outputs_unobserved", "Caller output references are dynamic, truncated, or unobserved.")
        if pinned_contract is not None:
            for out_name in sorted(set(pinned_contract["outputs"]) - target_outputs):
                _add_diff(diffs, "workflow_output_removed", "unverified_breaking", f"Target workflow removed output '{out_name}' (caller references unobserved).", output=out_name)

    pinned_envs = {(e["name"], e["conditional"]) for e in pinned_contract["environments"]} if pinned_contract is not None else set()
    for env in target_contract["environments"]:
        if (env["name"], env["conditional"]) in pinned_envs:
            continue
        if env["conditional"]:
            if pinned_contract is not None:
                _add_diff(diffs, "conditional_environment_binding_added", "informational", "Target workflow added a conditional job environment binding.", environment=env["name"])
        else:
            _add_diff(diffs, "environment_binding_added", "review", f"Target workflow requires unconditional job environment '{env['name']}'.", environment=env["name"])
            prereqs.append(f"Ensure GitHub Actions environment '{env['name']}' is configured before migrating.")


def _check_required_triggers(
    required_triggers: dict[str, list[str]],
    caller_interface: dict[str, Any] | None,
    diffs: list[dict[str, Any]],
    prereqs: list[str],
    uncertainty: list[dict[str, Any]],
    *,
    potential: bool = False,
) -> None:
    if not required_triggers:
        return
    caller_triggers = caller_interface.get("triggers") if isinstance(caller_interface, dict) and isinstance(caller_interface.get("triggers"), dict) else None
    if caller_triggers is None:
        _add_uncertainty(uncertainty, "caller_triggers_unobserved", "Cannot verify caller workflow trigger assumptions without observed caller_interface.triggers.")
        return
    severity = "unverified_breaking" if potential else "breaking"
    suffix = " (owning change applicability is unverified)" if potential else ""
    for event, req_types in sorted(required_triggers.items()):
        if event not in caller_triggers:
            _add_diff(diffs, "missing_required_trigger", severity, f"Target change expects caller trigger '{event}', which is absent{suffix}.", event=event)
            prereqs.append(f"Add '{event}' trigger to caller workflow.")
            continue
        actual_types = caller_triggers[event]
        if not req_types:
            continue
        if actual_types:
            effective_types = set(actual_types)
        elif event in DEFAULT_TRIGGER_TYPES:
            effective_types = set(DEFAULT_TRIGGER_TYPES[event])
        else:
            _add_uncertainty(uncertainty, "caller_trigger_types_unspecified", f"Caller trigger '{event}' omits explicit activity types; cannot confirm {req_types}.")
            continue
        missing_types = sorted(set(req_types) - effective_types)
        if missing_types:
            _add_diff(diffs, "missing_required_trigger_types", severity, f"Caller trigger '{event}' omits required action type(s): {', '.join(missing_types)}{suffix}.", event=event, missing_types=missing_types)
            prereqs.append(f"Add action type(s) {', '.join(missing_types)} to caller '{event}' trigger.")


def _lookup_policy_drift_for_caller(
    drift_report: dict[str, Any] | None,
    repo_slug: str,
    caller: dict[str, Any],
    repo_policy: dict[str, Any] | None,
    is_retired: bool,
    source_head_unknown: bool,
) -> tuple[str, str]:
    if is_retired:
        return "retired_excluded", "retired_excluded"
    if repo_policy is None:
        return "unmanaged", "unmanaged"

    pins_policy = repo_policy.get("pins")
    if not isinstance(pins_policy, dict):
        return "not_configured", "not_evaluated"

    target_wf, ref_kind, ref, pin_status = caller.get("target_workflow"), caller.get("ref_kind"), caller.get("ref"), caller.get("pin_status")
    approved_map = pins_policy.get("approved_workflow_revisions")
    allow_local = pins_policy.get("allow_local") is True
    classified = DR._classify_caller(
        caller,
        approved_revisions=approved_map,
        allow_local=allow_local,
        complete=True,
        incomplete_reason=None,
        source_head_unknown=source_head_unknown,
    )
    if classified["outcome"] == "indeterminate":
        approval = "unknown"
    elif ref_kind == "local":
        approval = "local_allowed" if allow_local else "not_approved"
    elif ref_kind == "sha" and isinstance(ref, str) and INV.SHA_RE.fullmatch(ref):
        approved_shas = approved_map.get(target_wf) if isinstance(approved_map, dict) and isinstance(target_wf, str) else None
        if isinstance(approved_shas, list) and ref in approved_shas:
            approval = "approved_exception"
        elif pin_status == "current":
            approval = "current_allowed"
        else:
            approval = "not_approved"
    else:
        approval = "not_approved"

    if drift_report is None:
        return approval, "unknown"
    repo_entry = next((r for r in drift_report.get("repositories", []) if r.get("repo", "").lower() == repo_slug.lower()), None)
    if repo_entry is None:
        return approval, "indeterminate"

    def _matches(entry: dict[str, Any]) -> bool:
        det = entry.get("details")
        return (
            entry.get("field") == "pins.reusable_callers"
            and isinstance(det, dict)
            and det.get("caller_file") == caller.get("caller_file")
            and det.get("job") == caller.get("job")
            and det.get("target_workflow") == target_wf
        )

    if any(_matches(d) for d in repo_entry.get("drift", [])):
        return approval, "drift"
    if any(_matches(u) for u in repo_entry.get("indeterminate", [])):
        return approval, "indeterminate"
    return approval, "clean"


def _dedupe_sorted(items: list[str]) -> list[str]:
    return sorted({item for item in items if isinstance(item, str) and item})


def _dedupe_uncertainty(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, Any]] = []
    for item in items:
        key = (str(item.get("code") or ""), str(item.get("detail") or ""))
        if key not in seen:
            seen.add(key)
            out.append(item)
    out.sort(key=lambda x: (str(x.get("code") or ""), str(x.get("detail") or "")))
    return out


def _build_base_caller_record(
    repo: str, category: str, caller: dict[str, Any], target_sha: str | None, policy_approval: str, policy_drift: str
) -> dict[str, Any]:
    ref_kind = caller.get("ref_kind") if isinstance(caller.get("ref_kind"), str) else "unknown"
    ref = caller.get("ref")
    if ref_kind == "sha" and isinstance(ref, str) and INV.SHA_RE.fullmatch(ref):
        immutability, resolved_rev = "immutable", ref
    elif ref_kind == "tag_or_branch":
        immutability, resolved_rev = "mutable", None
    elif ref_kind == "local":
        immutability, resolved_rev = "local", None
    else:
        immutability, resolved_rev = "unknown", None

    return {
        "repo": repo,
        "repository_category": category,
        "caller_file": caller.get("caller_file"),
        "job": caller.get("job"),
        "job_disabled": caller.get("job_disabled") is True,
        "executable": caller.get("executable", "unknown"),
        "inactive_reason": caller.get("inactive_reason"),
        "target_workflow": caller.get("target_workflow"),
        "configured_ref": caller.get("uses") or ref,
        "ref_kind": ref_kind,
        "reference_immutability": immutability,
        "resolved_revision": resolved_rev,
        "target_source_revision": target_sha or "unknown",
        "relevant_source_revision": "unknown",
        "recommended_target_revision": None,
        "effective_pin_status": caller.get("pin_status") if isinstance(caller.get("pin_status"), str) else "unknown",
        "revision_freshness": "unknown",
        "workflow_file_changed": None,
        "changed_dependencies": [],
        "policy_approval_status": policy_approval,
        "policy_drift_status": policy_drift,
        "intentionally_supported_revision": False,
        "compatibility": "unknown",
        "migration_necessity": "unknown",
        "migration_recommendation": "unknown_insufficient_evidence",
        "evidence_completeness": "insufficient",
        "interface_differences": [],
        "relevant_behavior_changes": [],
        "known_prerequisites": [],
        "evidence_references": [],
        "uncertainty": [],
    }


def _evaluate_inactive_override(rec: dict[str, Any], is_retired: bool) -> None:
    if is_retired:
        rec["compatibility"] = "not_applicable"
        rec["migration_necessity"] = "not_applicable"
        rec["migration_recommendation"] = "not_applicable"
        rec["recommended_target_revision"] = None
    elif rec["job_disabled"] or rec["executable"] is False:
        rec["migration_necessity"] = "not_applicable"
        rec["migration_recommendation"] = "not_applicable"
        rec["recommended_target_revision"] = None


def _check_target_trigger_prerequisites(
    wf_spec: dict[str, Any] | None,
    target_sha: str,
    caller_interface: dict[str, Any] | None,
    target_contract: dict[str, Any],
    rev_source: Any,
    diffs: list[dict[str, Any]],
    prereqs: list[str],
    uncertainty: list[dict[str, Any]],
) -> bool:
    """Validate all trigger prerequisites active at target_sha regardless of pinned revision.

    Returns True if any ancestry check failed (history_incomplete).
    """
    if wf_spec is None:
        return False
    ancestry_failed = False
    for change in wf_spec["changes"]:
        req_triggers = change.get("required_triggers")
        if not req_triggers:
            continue
        csha = change["commit_sha"]
        if not rev_source.has_commit(csha):
            ancestry_failed = True
            _add_uncertainty(uncertainty, "catalog_change_commit_unavailable", f"Catalog change '{change['id']}' commit {csha[:12]} is unavailable in revision source.")
            continue
        anc = rev_source.is_ancestor(csha, target_sha)
        if anc is None:
            ancestry_failed = True
            _add_uncertainty(uncertainty, "ancestry_check_failed", f"Could not verify ancestry for catalog change '{change['id']}'.")
            continue
        if not anc:
            continue
        match = _evaluate_applies_when(change.get("applies_when"), caller_interface, target_contract, None)
        if match == "not_matched":
            continue
        if match == "unknown":
            _add_uncertainty(uncertainty, "dynamic_or_unobserved_input_for_change", f"Could not exclude trigger prerequisite for '{change['id']}' because caller input is dynamic or unobserved.")
        _check_required_triggers(
            req_triggers, caller_interface, diffs, prereqs, uncertainty, potential=(match != "matched")
        )
    return ancestry_failed


def _is_caller_interface_incomplete(
    caller_interface: dict[str, Any] | None, uncertainty: list[dict[str, Any]]
) -> bool:
    if caller_interface is None:
        return True
    missing_core = any(caller_interface.get(k) is None for k in ("with", "secrets", "permissions", "triggers"))
    if missing_core:
        _add_uncertainty(
            uncertainty,
            "caller_interface_unobserved",
            "Inventory snapshot is missing one or more caller_interface fields (with/secrets/permissions/triggers).",
        )
    return missing_core or caller_interface.get("referenced_outputs") is None


def _validate_target_for_non_sha_migration(
    *,
    rec: dict[str, Any],
    caller: dict[str, Any],
    default_workflow_permissions: Any,
    compat_catalog: dict[str, Any] | None,
    rev_source: Any,
    target_sha: str | None,
) -> None:
    """Validate target eligibility and caller contract before recommending a SHA for mutable/local callers."""
    target_wf = rec["target_workflow"]
    wf_spec = compat_catalog["workflows"].get(target_wf) if isinstance(compat_catalog, dict) and isinstance(compat_catalog.get("workflows"), dict) else None
    wf_path = wf_spec["path"] if wf_spec else f".github/workflows/{target_wf}"
    dep_paths: list[str] = list(wf_spec["dependencies"]) if wf_spec else []
    caller_interface = _validate_caller_interface(caller.get("caller_interface"), rec["uncertainty"])

    if not target_sha or not INV.SHA_RE.fullmatch(target_sha):
        _add_uncertainty(rec["uncertainty"], "missing_target_revision", "Central repository target revision SHA is unknown.")
        rec["migration_recommendation"] = "review_required_before_migration"
        rec["recommended_target_revision"] = None
        rec["evidence_completeness"] = "insufficient"
        return

    if rev_source is None or not rev_source.has_commit(target_sha):
        _add_uncertainty(rec["uncertainty"], "target_revision_unavailable", f"Target revision {target_sha[:12]} is unavailable in the revision source.")
        rec["migration_recommendation"] = "review_required_before_migration"
        rec["recommended_target_revision"] = None
        rec["evidence_completeness"] = "insufficient"
        return

    latest_rel = rev_source.latest_touching_commit(target_sha, [wf_path, *dep_paths])
    if latest_rel:
        rec["relevant_source_revision"] = latest_rel

    target_text, target_blob = rev_source.get_file_text(target_sha, wf_path), rev_source.get_blob_sha(target_sha, wf_path)
    if target_text is None or target_blob is None:
        _add_uncertainty(rec["uncertainty"], "target_workflow_missing", f"Workflow '{wf_path}' does not exist at target revision {target_sha[:12]}.")
        rec["migration_recommendation"] = "review_required_before_migration"
        rec["recommended_target_revision"] = None
        rec["evidence_completeness"] = "insufficient"
        return
    target_contract = parse_reusable_workflow_contract(target_text)
    if target_contract is None:
        _add_uncertainty(rec["uncertainty"], "target_workflow_unparseable", f"Could not parse workflow_call contract for '{wf_path}' at {target_sha[:12]}.")
        rec["migration_recommendation"] = "review_required_before_migration"
        rec["recommended_target_revision"] = None
        rec["evidence_completeness"] = "insufficient"
        return

    diffs: list[dict[str, Any]] = []
    prereqs: list[str] = list(rec["known_prerequisites"])
    evidence: list[str] = list(rec["evidence_references"])
    _diff_inputs(None, target_contract, caller_interface, diffs, prereqs)
    _diff_secrets(None, target_contract, caller_interface, diffs, prereqs, rec["uncertainty"])
    _diff_permissions(None, target_contract, caller_interface, default_workflow_permissions, diffs, prereqs, rec["uncertainty"])
    _diff_outputs_and_environments(None, target_contract, caller_interface, diffs, prereqs, rec["uncertainty"])
    anc_failed = _check_target_trigger_prerequisites(
        wf_spec, target_sha, caller_interface, target_contract, rev_source, diffs, prereqs, rec["uncertainty"]
    )

    missing_deps = [dep for dep in dep_paths if rev_source.get_blob_sha(target_sha, dep) is None]
    for dep in missing_deps:
        _add_uncertainty(rec["uncertainty"], "declared_dependency_missing", f"Declared dependency '{dep}' is absent at target revision {target_sha[:12]}.")

    target_unsup = False
    target_pot_unsup = False
    if wf_spec is not None:
        sup = _evaluate_supported_revisions(
            wf_spec, "", target_sha, caller_interface, None, target_contract, [], prereqs, evidence, rec["uncertainty"]
        )
        target_unsup = sup["target_unsupported"]
        target_pot_unsup = sup["target_potentially_unsupported"]

    rec["interface_differences"] = diffs
    rec["known_prerequisites"] = _dedupe_sorted(prereqs)
    rec["evidence_references"] = _dedupe_sorted(evidence)

    has_breaking = any(d["severity"] == "breaking" for d in diffs)
    has_unverified_breaking = any(d["severity"] == "unverified_breaking" for d in diffs)
    has_review_diff = any(d["severity"] == "review" for d in diffs)
    uncertainty_codes = {u.get("code") for u in rec["uncertainty"]}
    has_unverified_prereq = bool(uncertainty_codes & UNVERIFIED_PREREQ_CODES)
    unverified_caller = _is_caller_interface_incomplete(caller_interface, rec["uncertainty"])

    if has_breaking:
        rec["compatibility"] = "incompatible_caller_requirements"
    target_unusable = target_unsup or target_pot_unsup or bool(missing_deps) or anc_failed
    if target_unusable or has_breaking or has_unverified_breaking or has_review_diff or has_unverified_prereq or unverified_caller:
        rec["migration_recommendation"] = "review_required_before_migration"
        rec["recommended_target_revision"] = None if target_unusable else target_sha
        rec["evidence_completeness"] = "insufficient" if (target_unusable or has_unverified_breaking or unverified_caller) else "partial"
    else:
        rec["migration_recommendation"] = "migration_required"
        rec["recommended_target_revision"] = target_sha


def _evaluate_non_sha_caller(
    rec: dict[str, Any],
    caller: dict[str, Any],
    repo_policy: dict[str, Any] | None,
    is_retired: bool,
    *,
    default_workflow_permissions: Any = "unknown",
    compat_catalog: dict[str, Any] | None = None,
    rev_source: Any = None,
    target_sha: str | None = None,
) -> bool:
    if not DR._is_observed_workflow_name(rec["target_workflow"]):
        _add_uncertainty(rec["uncertainty"], "malformed_caller_observation", "Caller target_workflow is missing or invalid.")
        _evaluate_inactive_override(rec, is_retired)
        return True
    raw_ref_kind = caller.get("ref_kind", DR.MISSING)
    raw_pin_status = caller.get("pin_status", DR.MISSING)
    raw_ref = caller.get("ref", DR.MISSING)

    if (
        not isinstance(raw_pin_status, str)
        or raw_pin_status not in DR.CALLER_PIN_STATUSES
        or not isinstance(raw_ref_kind, str)
        or raw_ref_kind not in DR.CALLER_REF_KINDS
        or raw_ref is DR.MISSING
    ):
        _add_uncertainty(rec["uncertainty"], "malformed_caller_observation", "Caller pin_status, ref_kind, or ref is missing or invalid.")
        _evaluate_inactive_override(rec, is_retired)
        return True
    if raw_ref_kind == "local":
        if raw_pin_status != "local" or raw_ref is not None:
            _add_uncertainty(rec["uncertainty"], "malformed_caller_observation", "Contradictory local caller reference metadata.")
            _evaluate_inactive_override(rec, is_retired)
            return True
        rec["revision_freshness"] = "local"
        pins_policy = repo_policy.get("pins") if isinstance(repo_policy, dict) and isinstance(repo_policy.get("pins"), dict) else {}
        if not is_retired and pins_policy.get("allow_local") is False:
            _set_outcome(rec, "not_applicable", "required", "migration_required", "complete")
            rec["known_prerequisites"].append("Replace local reusable workflow reference with an immutable 40-character commit SHA pin.")
            _validate_target_for_non_sha_migration(
                rec=rec, caller=caller, default_workflow_permissions=default_workflow_permissions,
                compat_catalog=compat_catalog, rev_source=rev_source, target_sha=target_sha,
            )
        else:
            _set_outcome(rec, "not_applicable", "not_applicable", "not_applicable", "complete")
        _evaluate_inactive_override(rec, is_retired)
        return True
    if raw_ref_kind == "tag_or_branch":
        if raw_pin_status != "unpinned" or not isinstance(raw_ref, str) or not raw_ref or INV.SHA_RE.fullmatch(raw_ref) is not None:
            _add_uncertainty(rec["uncertainty"], "malformed_caller_observation", "Contradictory mutable caller reference metadata.")
            _evaluate_inactive_override(rec, is_retired)
            return True
        rec["revision_freshness"] = "unpinned"
        _set_outcome(rec, "unknown", "required", "migration_required", "partial")
        rec["known_prerequisites"].append("Replace mutable branch or tag reference with an immutable 40-character commit SHA.")
        _add_uncertainty(rec["uncertainty"], "mutable_reference", "Mutable tag or branch references cannot bind a deterministic workflow revision.")
        if not is_retired:
            _validate_target_for_non_sha_migration(
                rec=rec, caller=caller, default_workflow_permissions=default_workflow_permissions,
                compat_catalog=compat_catalog, rev_source=rev_source, target_sha=target_sha,
            )
        _evaluate_inactive_override(rec, is_retired)
        return True
    if raw_pin_status not in ("current", "stale", "unknown") or not rec["resolved_revision"]:
        _add_uncertainty(rec["uncertainty"], "malformed_caller_observation", "Contradictory SHA caller reference or pin_status metadata.")
        _evaluate_inactive_override(rec, is_retired)
        return True
    return False


def _evaluate_supported_revisions(
    wf_spec: dict[str, Any],
    pinned_sha: str,
    target_sha: str,
    caller_interface: dict[str, Any] | None,
    pinned_contract: dict[str, Any] | None,
    target_contract: dict[str, Any] | None,
    relevant_changes: list[dict[str, Any]],
    prereqs: list[str],
    evidence: list[str],
    uncertainty: list[dict[str, Any]],
) -> dict[str, bool]:
    intentionally_supported = False
    explicitly_unsupported = False
    potentially_unsupported = False
    deprecated_revision = False
    target_unsupported = False
    target_potentially_unsupported = False

    for sup in wf_spec["supported_revisions"]:
        sha = sup["commit_sha"]
        if sha == pinned_sha:
            pin_match = _evaluate_applies_when(sup.get("applies_when"), caller_interface, pinned_contract, None)
            if pin_match == "unknown":
                _add_uncertainty(uncertainty, "support_condition_unverified", f"Cannot verify applies_when condition for supported_revisions entry {pinned_sha[:12]}.")
                if sup["status"] == "unsupported":
                    potentially_unsupported = True
            elif pin_match == "matched":
                evidence.extend(sup["evidence"])
                if sup["status"] == "supported":
                    intentionally_supported = True
                elif sup["status"] == "deprecated":
                    deprecated_revision = True
                    prereqs.append(f"Pinned revision {pinned_sha[:12]} is deprecated: {sup['rationale']}")
                elif sup["status"] == "unsupported":
                    explicitly_unsupported = True
        if sha == target_sha and sup["status"] == "unsupported":
            tgt_match = _evaluate_applies_when(sup.get("applies_when"), caller_interface, target_contract, None)
            if tgt_match == "unknown":
                target_potentially_unsupported = True
                _add_uncertainty(uncertainty, "target_support_condition_unverified", f"Cannot verify applies_when condition for unsupported target revision {target_sha[:12]}.")
            elif tgt_match == "matched":
                target_unsupported = True
                evidence.extend(sup["evidence"])
                prereqs.append(f"Target revision {target_sha[:12]} is declared unsupported: {sup['rationale']}; select a supported target revision before migrating.")

    has_confirmed_required_fix = any(
        c["applicability"] == "confirmed"
        and (c["impact"] == "required_fix" or c["compatibility_of_older_revisions"] == "incompatible_missing_required")
        for c in relevant_changes
    )
    contradiction = intentionally_supported and (explicitly_unsupported or has_confirmed_required_fix)
    if contradiction:
        _add_uncertainty(
            uncertainty,
            "contradictory_declarations",
            f"Revision {pinned_sha[:12]} is declared supported, but subsequent applicable required_fix or unsupported declarations contradict it.",
        )
    return {
        "intentionally_supported": intentionally_supported and not contradiction,
        "deprecated_revision": deprecated_revision,
        "explicitly_unsupported": explicitly_unsupported,
        "potentially_unsupported": potentially_unsupported,
        "target_unsupported": target_unsupported,
        "target_potentially_unsupported": target_potentially_unsupported,
        "contradiction": contradiction,
    }


def _assess_revision_changes(
    *,
    wf_spec: dict[str, Any] | None,
    pinned_sha: str,
    target_sha: str,
    touching_commits: list[str] | None,
    workflow_changed: bool,
    changed_deps: list[str],
    caller_interface: dict[str, Any] | None,
    pinned_contract: dict[str, Any] | None,
    target_contract: dict[str, Any] | None,
    rev_source: Any,
    diffs: list[dict[str, Any]],
    prereqs: list[str],
    evidence: list[str],
    uncertainty: list[dict[str, Any]],
) -> dict[str, Any]:
    history_incomplete = False
    reverted_changes = False
    if touching_commits is None:
        history_incomplete = True
        _add_uncertainty(uncertainty, "history_unavailable", "Relevant commit history could not be enumerated between pinned and target revisions.")
    elif (workflow_changed or changed_deps) and not touching_commits:
        history_incomplete = True
        _add_uncertainty(uncertainty, "history_unavailable", "Relevant commit history could not be enumerated for changed workflow or dependencies.")
    elif not workflow_changed and not changed_deps and touching_commits:
        reverted_changes = True
        _add_uncertainty(
            uncertainty,
            "reverted_workflow_changes",
            f"Workflow or declared dependencies had {len(touching_commits)} intervening commit(s) reverted back to pinned content.",
            commits=list(touching_commits),
        )
    commits_list = list(touching_commits or [])

    if wf_spec is None:
        _add_uncertainty(uncertainty, "missing_compatibility_declaration", "Workflow is not declared in the compatibility catalog.")
        if commits_list:
            _add_uncertainty(uncertainty, "unassessed_workflow_changes", f"{len(commits_list)} workflow commit(s) lack compatibility declarations.", commits=commits_list)
        return {
            "relevant_changes": [], "unassessed_commits": commits_list,
            "history_incomplete": history_incomplete, "reverted_changes": reverted_changes,
            "intentionally_supported": False, "deprecated_revision": False,
            "explicitly_unsupported": False, "potentially_unsupported": False,
            "target_unsupported": False, "target_potentially_unsupported": False,
            "contradiction": False,
        }

    touching_set = set(commits_list)
    assessed_through = wf_spec.get("assessed_through")
    assessed_valid = bool(assessed_through and rev_source.has_commit(assessed_through))
    if assessed_through and not assessed_valid:
        history_incomplete = True
        _add_uncertainty(uncertainty, "assessed_through_unavailable", f"Catalog assessed_through commit {assessed_through[:12]} is unavailable in revision source.")

    declared_change_shas: set[str] = set()
    relevant_changes: list[dict[str, Any]] = []
    for change in wf_spec["changes"]:
        csha = change["commit_sha"]
        declared_change_shas.add(csha)
        if not rev_source.has_commit(csha):
            history_incomplete = True
            _add_uncertainty(uncertainty, "catalog_change_commit_unavailable", f"Catalog change '{change['id']}' commit {csha[:12]} is unavailable in revision source.")
            continue
        in_range = csha in touching_set
        if not in_range:
            anc_target = rev_source.is_ancestor(csha, target_sha)
            anc_pinned = rev_source.is_ancestor(csha, pinned_sha)
            if anc_target is None or anc_pinned is None:
                history_incomplete = True
                _add_uncertainty(uncertainty, "ancestry_check_failed", f"Could not verify ancestry for catalog change '{change['id']}'.")
                continue
            in_range = bool(anc_target and not anc_pinned)
        if not in_range:
            continue
        pin_match = _evaluate_applies_when(change.get("applies_when"), caller_interface, pinned_contract, None)
        tgt_match = _evaluate_applies_when(change.get("applies_when"), caller_interface, target_contract, None)
        if pin_match == "matched" or tgt_match == "matched":
            match = "matched"
        elif pin_match == "unknown" or tgt_match == "unknown":
            match = "unknown"
        else:
            match = "not_matched"
        if match == "not_matched":
            continue
        if match == "unknown":
            _add_uncertainty(uncertainty, "dynamic_or_unobserved_input_for_change", f"Could not exclude change '{change['id']}' because caller input is dynamic or unobserved.")
        relevant_changes.append(
            {
                "id": change["id"], "commit_sha": csha, "impact": change["impact"],
                "migration_necessity": change["migration_necessity"],
                "compatibility_of_older_revisions": change["compatibility_of_older_revisions"],
                "categories": change["categories"], "summary": change["summary"],
                "applicability": "confirmed" if match == "matched" else "potential",
                "evidence": change["evidence"],
            }
        )
        prereqs.extend(change.get("prerequisites") or [])
        evidence.extend(change["evidence"])

    unassessed_commits: list[str] = []
    for csha in commits_list:
        if csha in declared_change_shas:
            continue
        if assessed_valid:
            anc_assessed = rev_source.is_ancestor(csha, assessed_through)
            if anc_assessed is True:
                continue
            if anc_assessed is None:
                history_incomplete = True
                _add_uncertainty(uncertainty, "ancestry_check_failed", f"Could not verify whether commit {csha[:12]} precedes assessed_through.")
        unassessed_commits.append(csha)

    if unassessed_commits:
        code = "unassessed_dependency_changes" if (not workflow_changed and changed_deps) else "unassessed_workflow_changes"
        _add_uncertainty(uncertainty, code, f"{len(unassessed_commits)} commit(s) touching workflow or dependencies are not covered by compatibility evidence.", commits=unassessed_commits)
    elif assessed_valid and commits_list and not history_incomplete:
        evidence.append(f"catalog:assessed_through:{assessed_through[:12]}")

    sup = _evaluate_supported_revisions(
        wf_spec, pinned_sha, target_sha, caller_interface, pinned_contract, target_contract,
        relevant_changes, prereqs, evidence, uncertainty,
    )
    return {
        "relevant_changes": relevant_changes, "unassessed_commits": unassessed_commits,
        "history_incomplete": history_incomplete, "reverted_changes": reverted_changes, **sup,
    }


def _assign_recommended_target(
    rec: dict[str, Any],
    target_sha: str | None,
    assessment: dict[str, Any],
    pinned_equals_target: bool,
    missing_deps: list[str] | None = None,
) -> None:
    action = rec["migration_recommendation"]
    if (
        not target_sha
        or pinned_equals_target
        or action in ("keep_pin", "not_applicable", "unknown_insufficient_evidence")
        or bool(missing_deps)
        or assessment.get("target_unsupported")
        or assessment.get("target_potentially_unsupported")
        or assessment.get("reverted_changes")
        or assessment.get("contradiction")
        or rec["revision_freshness"] in ("ahead", "diverged")
    ):
        rec["recommended_target_revision"] = None
        return
    rec["recommended_target_revision"] = target_sha


def _decide_outcome(
    *,
    rec: dict[str, Any],
    diffs: list[dict[str, Any]],
    assessment: dict[str, Any],
    workflow_changed: bool,
    changed_deps: list[str],
    missing_deps: list[str],
    wf_spec_present: bool,
    tree_changed: bool,
    pinned_equals_target: bool = False,
) -> None:
    relevant_changes = assessment["relevant_changes"]
    unassessed = assessment["unassessed_commits"]
    history_incomplete = assessment.get("history_incomplete", False)
    reverted_changes = assessment.get("reverted_changes", False)
    deprecated_revision = assessment.get("deprecated_revision", False)
    target_unsupported = assessment.get("target_unsupported", False)
    target_pot_unsupported = assessment.get("target_potentially_unsupported", False)

    has_breaking_diff = any(d["severity"] == "breaking" for d in diffs)
    has_unverified_breaking = any(d["severity"] == "unverified_breaking" for d in diffs)
    has_review_diff = any(d["severity"] == "review" for d in diffs)
    has_confirmed_breaking_change = any(
        c["applicability"] == "confirmed" and c["impact"] == "breaking_caller_change" for c in relevant_changes
    )
    has_potential_breaking_change = any(
        c["applicability"] != "confirmed" and c["impact"] == "breaking_caller_change" for c in relevant_changes
    )
    is_req_change = lambda c: c["impact"] == "required_fix" or c["compatibility_of_older_revisions"] == "incompatible_missing_required"
    has_confirmed_required_fix = assessment.get("explicitly_unsupported", False) or any(
        c["applicability"] == "confirmed" and is_req_change(c) for c in relevant_changes
    )
    has_potential_required_fix = assessment.get("potentially_unsupported", False) or any(
        c["applicability"] != "confirmed" and is_req_change(c) for c in relevant_changes
    )
    has_review_change = any(c["migration_necessity"] == "review_required" or c["impact"] == "behavior_change" for c in relevant_changes)
    has_optional_change = any(c["impact"] == "optional_feature" or c["migration_necessity"] == "optional" for c in relevant_changes)
    uncertainty_codes = {u.get("code") for u in rec["uncertainty"]}
    has_unverified_prereq = bool(uncertainty_codes & UNVERIFIED_PREREQ_CODES)
    has_malformed_iface = "malformed_caller_interface" in uncertainty_codes
    incomplete_coverage = bool(unassessed) or history_incomplete or bool(missing_deps)
    completeness = "partial" if (incomplete_coverage or rec["uncertainty"]) else "complete"

    if assessment["contradiction"]:
        _set_outcome(rec, "unknown", "review_required", "review_required_before_migration", "insufficient")
        return
    if reverted_changes and (
        has_confirmed_required_fix or has_potential_required_fix or has_confirmed_breaking_change
        or has_potential_breaking_change or has_review_change or incomplete_coverage
    ):
        rec["known_prerequisites"].append("Intervening workflow or dependency changes were reverted back to pinned content; verify target revision before migrating.")
        _set_outcome(rec, "unknown", "review_required", "review_required_before_migration", "insufficient")
        return
    if has_breaking_diff or has_confirmed_breaking_change:
        necessity = "required" if has_confirmed_required_fix else "review_required"
        _set_outcome(rec, "incompatible_caller_requirements", necessity, "review_required_before_migration", completeness)
        return
    if has_unverified_breaking or has_potential_breaking_change:
        necessity = "required" if has_confirmed_required_fix else "review_required"
        _set_outcome(rec, "unknown", necessity, "review_required_before_migration", "insufficient")
        return
    if has_confirmed_required_fix:
        if pinned_equals_target or target_unsupported or target_pot_unsupported:
            _set_outcome(rec, "incompatible_missing_required", "required", "review_required_before_migration", completeness)
        elif incomplete_coverage or has_review_diff or has_review_change or has_unverified_prereq:
            _set_outcome(rec, "incompatible_missing_required", "required", "review_required_before_migration", "partial")
        else:
            _set_outcome(rec, "incompatible_missing_required", "required", "migration_required", completeness)
        return
    if has_potential_required_fix or has_malformed_iface:
        _set_outcome(rec, "unknown", "review_required", "review_required_before_migration", "insufficient")
        return

    if not workflow_changed and not changed_deps:
        if incomplete_coverage or reverted_changes or has_unverified_prereq:
            _set_outcome(rec, "unknown", "unknown", "unknown_insufficient_evidence", "insufficient")
            return
        if not wf_spec_present and tree_changed:
            _add_uncertainty(rec["uncertainty"], "missing_dependency_declaration", "Workflow file is unchanged, but the workflow has no compatibility/dependency declaration and other central repository files changed.")
            _set_outcome(rec, "unknown", "unknown", "unknown_insufficient_evidence", "insufficient")
            return
        if deprecated_revision:
            if pinned_equals_target or target_unsupported or target_pot_unsupported:
                if pinned_equals_target:
                    rec["known_prerequisites"].append("Target revision is the same deprecated revision as the current pin; select a newer supported target revision.")
                _set_outcome(rec, "compatible_unchanged", "review_required", "review_required_before_migration", completeness)
            else:
                _set_outcome(rec, "compatible_unchanged", "optional", "optional_upgrade", completeness)
            return
        _set_outcome(rec, "compatible_unchanged", "none", "keep_pin", completeness)
        return

    if has_review_diff or has_review_change:
        if incomplete_coverage or has_unverified_prereq:
            _set_outcome(rec, "unknown", "review_required", "review_required_before_migration", "insufficient")
        else:
            _set_outcome(rec, "compatible_with_behavior_differences", "review_required", "review_required_before_migration", completeness)
    elif incomplete_coverage or has_unverified_prereq:
        _set_outcome(rec, "unknown", "unknown", "unknown_insufficient_evidence", "insufficient")
    elif has_optional_change or deprecated_revision:
        if target_unsupported or target_pot_unsupported:
            _set_outcome(rec, "unknown" if target_pot_unsupported else ("compatible_missing_optional" if has_optional_change else "compatible"), "review_required", "review_required_before_migration", "insufficient" if target_pot_unsupported else completeness)
        else:
            _set_outcome(rec, "compatible_missing_optional" if has_optional_change else "compatible", "optional", "optional_upgrade", completeness)
    else:
        _set_outcome(rec, "compatible", "none", "keep_pin", completeness)


def _load_workflow_contracts(
    rev_source: Any, pinned_sha: str, target_sha: str, wf_path: str, rec: dict[str, Any]
) -> tuple[str, dict[str, Any], str, dict[str, Any]] | None:
    target_text, target_blob = rev_source.get_file_text(target_sha, wf_path), rev_source.get_blob_sha(target_sha, wf_path)
    if target_text is None or target_blob is None:
        _add_uncertainty(rec["uncertainty"], "target_workflow_missing", f"Workflow '{wf_path}' does not exist at target revision {target_sha[:12]}.")
        return None
    target_contract = parse_reusable_workflow_contract(target_text)
    if target_contract is None:
        _add_uncertainty(rec["uncertainty"], "target_workflow_unparseable", f"Could not parse workflow_call contract for '{wf_path}' at {target_sha[:12]}.")
        return None
    if not rev_source.has_commit(pinned_sha):
        _add_uncertainty(rec["uncertainty"], "pinned_revision_unavailable", f"Pinned commit {pinned_sha[:12]} is deleted or unavailable in the revision source.")
        return None
    pinned_text, pinned_blob = rev_source.get_file_text(pinned_sha, wf_path), rev_source.get_blob_sha(pinned_sha, wf_path)
    if pinned_text is None or pinned_blob is None:
        _add_uncertainty(rec["uncertainty"], "pinned_workflow_missing", f"Workflow '{wf_path}' does not exist at pinned revision {pinned_sha[:12]}.")
        return None
    pinned_contract = parse_reusable_workflow_contract(pinned_text)
    if pinned_contract is None:
        _add_uncertainty(rec["uncertainty"], "pinned_workflow_unparseable", f"Could not parse workflow_call contract for '{wf_path}' at {pinned_sha[:12]}.")
        return None
    return pinned_blob, pinned_contract, target_blob, target_contract


def _evaluate_non_ancestor_sha(
    rec: dict[str, Any],
    rev_source: Any,
    pinned_sha: str,
    target_sha: str,
    pinned_blob: str,
    target_blob: str,
    diffs: list[dict[str, Any]],
    prereqs: list[str],
    evidence: list[str],
) -> None:
    rev_anc = rev_source.is_ancestor(target_sha, pinned_sha)
    if rev_anc is None:
        rec["revision_freshness"] = "unknown"
        _add_uncertainty(rec["uncertainty"], "ancestry_check_failed", f"Could not determine commit ancestry between {target_sha[:12]} and {pinned_sha[:12]}.")
        rec["workflow_file_changed"] = pinned_blob != target_blob
        rec["interface_differences"] = diffs
        rec["known_prerequisites"] = _dedupe_sorted(prereqs)
        rec["evidence_references"] = _dedupe_sorted(evidence)
        _set_outcome(rec, "unknown", "unknown", "unknown_insufficient_evidence", "insufficient")
        return
    if rev_anc:
        rec["revision_freshness"] = "ahead"
        _add_uncertainty(rec["uncertainty"], "pinned_revision_ahead_of_target", f"Pinned commit {pinned_sha[:12]} is ahead of target revision {target_sha[:12]}.")
    else:
        rec["revision_freshness"] = "diverged"
        _add_uncertainty(rec["uncertainty"], "revision_not_ancestor_of_target", f"Pinned commit {pinned_sha[:12]} is not an ancestor of target revision {target_sha[:12]}.")
    rec["workflow_file_changed"] = pinned_blob != target_blob
    rec["interface_differences"] = diffs
    rec["known_prerequisites"] = _dedupe_sorted(prereqs)
    rec["evidence_references"] = _dedupe_sorted(evidence)
    compat = "incompatible_caller_requirements" if any(d["severity"] == "breaking" for d in diffs) else "unknown"
    _set_outcome(rec, compat, "review_required", "review_required_before_migration", "insufficient")


def _evaluate_sha_caller(
    *,
    rec: dict[str, Any],
    caller: dict[str, Any],
    default_workflow_permissions: Any,
    compat_catalog: dict[str, Any] | None,
    rev_source: Any,
    target_sha: str | None,
    is_retired: bool,
) -> None:
    target_wf, pinned_sha = rec["target_workflow"], rec["resolved_revision"]
    assert isinstance(target_wf, str) and isinstance(pinned_sha, str)

    wf_spec = compat_catalog["workflows"].get(target_wf) if isinstance(compat_catalog, dict) and isinstance(compat_catalog.get("workflows"), dict) else None
    wf_path = wf_spec["path"] if wf_spec else f".github/workflows/{target_wf}"
    dep_paths: list[str] = list(wf_spec["dependencies"]) if wf_spec else []
    relevant_paths = [wf_path, *dep_paths]

    caller_interface = _validate_caller_interface(caller.get("caller_interface"), rec["uncertainty"])

    if not target_sha or not INV.SHA_RE.fullmatch(target_sha):
        _add_uncertainty(rec["uncertainty"], "missing_target_revision", "Central repository target revision SHA is unknown.")
        _evaluate_inactive_override(rec, is_retired)
        return

    if rev_source is None or not rev_source.has_commit(target_sha):
        _add_uncertainty(rec["uncertainty"], "target_revision_unavailable", f"Target revision {target_sha[:12]} is unavailable in the revision source.")
        if pinned_sha == target_sha:
            rec["revision_freshness"] = "current"
            rec["evidence_references"] = [f"inventory:pinned_equals_target:{target_sha[:12]}"]
        _set_outcome(rec, "unknown", "unknown", "unknown_insufficient_evidence", "insufficient")
        _evaluate_inactive_override(rec, is_retired)
        return

    latest_rel = rev_source.latest_touching_commit(target_sha, relevant_paths)
    if latest_rel:
        rec["relevant_source_revision"] = latest_rel

    loaded = _load_workflow_contracts(rev_source, pinned_sha, target_sha, wf_path, rec)
    if loaded is None:
        _evaluate_inactive_override(rec, is_retired)
        return
    pinned_blob, pinned_contract, target_blob, target_contract = loaded

    diffs: list[dict[str, Any]] = []
    prereqs: list[str] = []
    evidence: list[str] = []
    _diff_inputs(pinned_contract, target_contract, caller_interface, diffs, prereqs)
    _diff_secrets(pinned_contract, target_contract, caller_interface, diffs, prereqs, rec["uncertainty"])
    _diff_permissions(pinned_contract, target_contract, caller_interface, default_workflow_permissions, diffs, prereqs, rec["uncertainty"])
    _diff_outputs_and_environments(pinned_contract, target_contract, caller_interface, diffs, prereqs, rec["uncertainty"])
    trig_anc_failed = _check_target_trigger_prerequisites(
        wf_spec, target_sha, caller_interface, target_contract, rev_source, diffs, prereqs, rec["uncertainty"]
    )

    if pinned_sha == target_sha:
        rec["revision_freshness"] = "current"
        rec["workflow_file_changed"] = False
        evidence.append(f"git:pinned_equals_target:{target_sha[:12]}")
        missing_deps = [dep for dep in dep_paths if rev_source.get_blob_sha(target_sha, dep) is None]
        for dep in missing_deps:
            _add_uncertainty(rec["uncertainty"], "declared_dependency_missing", f"Declared dependency '{dep}' is absent at target revision {target_sha[:12]}.")
        if wf_spec is not None:
            sup = _evaluate_supported_revisions(
                wf_spec, pinned_sha, target_sha, caller_interface, pinned_contract, target_contract,
                [], prereqs, evidence, rec["uncertainty"],
            )
        else:
            sup = {
                "intentionally_supported": False, "deprecated_revision": False,
                "explicitly_unsupported": False, "potentially_unsupported": False,
                "target_unsupported": False, "target_potentially_unsupported": False,
                "contradiction": False,
            }
        rec["intentionally_supported_revision"] = sup["intentionally_supported"]
        rec["interface_differences"], rec["known_prerequisites"], rec["evidence_references"] = diffs, _dedupe_sorted(prereqs), _dedupe_sorted(evidence)
        _decide_outcome(
            rec=rec, diffs=diffs,
            assessment={"relevant_changes": [], "unassessed_commits": [], "history_incomplete": trig_anc_failed, "reverted_changes": False, **sup},
            workflow_changed=False, changed_deps=[], missing_deps=missing_deps,
            wf_spec_present=wf_spec is not None, tree_changed=False, pinned_equals_target=True,
        )
        _assign_recommended_target(rec, target_sha, {"reverted_changes": False, **sup}, pinned_equals_target=True, missing_deps=missing_deps)
        _evaluate_inactive_override(rec, is_retired)
        return

    ancestry = rev_source.is_ancestor(pinned_sha, target_sha)
    if ancestry is None:
        _add_uncertainty(rec["uncertainty"], "ancestry_check_failed", f"Could not determine commit ancestry between {pinned_sha[:12]} and {target_sha[:12]}.")
        _set_outcome(rec, "unknown", "unknown", "unknown_insufficient_evidence", "insufficient")
        _evaluate_inactive_override(rec, is_retired)
        return
    if not ancestry:
        _evaluate_non_ancestor_sha(rec, rev_source, pinned_sha, target_sha, pinned_blob, target_blob, diffs, prereqs, evidence)
        _evaluate_inactive_override(rec, is_retired)
        return

    workflow_changed = pinned_blob != target_blob
    changed_deps: list[str] = []
    missing_deps: list[str] = []
    for dep in dep_paths:
        p_dep, t_dep = rev_source.get_blob_sha(pinned_sha, dep), rev_source.get_blob_sha(target_sha, dep)
        if t_dep is None:
            missing_deps.append(dep)
            if p_dep is not None:
                changed_deps.append(dep)
            _add_uncertainty(rec["uncertainty"], "declared_dependency_missing", f"Declared dependency '{dep}' is absent at target revision {target_sha[:12]}.")
        elif p_dep != t_dep:
            changed_deps.append(dep)
    changed_deps.sort()
    rec["workflow_file_changed"], rec["changed_dependencies"] = workflow_changed, changed_deps

    if not workflow_changed and not changed_deps:
        rec["revision_freshness"] = "repo_stale_workflow_current"
        evidence.append(f"git:blob_identical:{wf_path}@{pinned_blob[:12]}")
        if wf_spec is not None and not missing_deps:
            evidence.append(f"catalog:dependencies_verified:{len(dep_paths)}")
    elif not workflow_changed and changed_deps:
        rec["revision_freshness"] = "dependency_changed"
        evidence.extend([f"git:blob_identical:{wf_path}@{pinned_blob[:12]}", f"git:dependencies_changed:{','.join(changed_deps)}"])
    else:
        rec["revision_freshness"] = "workflow_stale"
        evidence.append(f"git:workflow_changed:{pinned_sha[:12]}..{target_sha[:12]}")

    touching_commits = rev_source.list_touching_commits(pinned_sha, target_sha, relevant_paths)
    assessment = _assess_revision_changes(
        wf_spec=wf_spec, pinned_sha=pinned_sha, target_sha=target_sha, touching_commits=touching_commits,
        workflow_changed=workflow_changed, changed_deps=changed_deps, caller_interface=caller_interface,
        pinned_contract=pinned_contract, target_contract=target_contract, rev_source=rev_source,
        diffs=diffs, prereqs=prereqs, evidence=evidence, uncertainty=rec["uncertainty"],
    )
    if trig_anc_failed:
        assessment["history_incomplete"] = True
    p_tree, t_tree = rev_source.get_tree_sha(pinned_sha), rev_source.get_tree_sha(target_sha)
    if p_tree is None or t_tree is None:
        tree_changed = True
        if wf_spec is None:
            _add_uncertainty(rec["uncertainty"], "tree_revision_unavailable", "Could not compare central repository tree objects between pinned and target revisions.")
    else:
        tree_changed = p_tree != t_tree
    rec["intentionally_supported_revision"] = assessment["intentionally_supported"]
    rec["interface_differences"] = diffs
    rec["relevant_behavior_changes"] = assessment["relevant_changes"]
    rec["known_prerequisites"] = _dedupe_sorted(prereqs)
    rec["evidence_references"] = _dedupe_sorted(evidence)
    _decide_outcome(
        rec=rec, diffs=diffs, assessment=assessment, workflow_changed=workflow_changed,
        changed_deps=changed_deps, missing_deps=missing_deps, wf_spec_present=wf_spec is not None, tree_changed=tree_changed,
    )
    _assign_recommended_target(rec, target_sha, assessment, pinned_equals_target=False, missing_deps=missing_deps)
    _evaluate_inactive_override(rec, is_retired)


def _extract_catalog_metadata(
    raw_catalog: dict[str, Any] | None,
) -> tuple[dict[str, Any] | None, dict[str, str], dict[str, dict[str, Any]]]:
    if raw_catalog is None:
        return None, {}, {}
    materialized = RP.materialize_catalog(raw_catalog)
    categories = {
        slug.lower(): entry["category"]
        for slug, entry in (raw_catalog.get("repositories") or {}).items()
        if isinstance(slug, str) and isinstance(entry, dict) and isinstance(entry.get("category"), str)
    }
    retired: dict[str, dict[str, Any]] = {}
    for slug, entry in (raw_catalog.get("retired_repositories") or {}).items():
        if isinstance(slug, str) and isinstance(entry, dict):
            retired[slug.lower()] = {
                "repo": slug,
                "reason": str(entry.get("reason") or "retired"),
                **({"replaced_by": entry["replaced_by"]} if "replaced_by" in entry else {}),
            }
            categories[slug.lower()] = "retired"
    return materialized, categories, retired


def _section_item(rec: dict[str, Any]) -> dict[str, Any]:
    keys = (
        "repo", "repository_category", "caller_file", "job", "target_workflow",
        "resolved_revision", "recommended_target_revision", "configured_ref",
        "effective_pin_status", "revision_freshness", "policy_approval_status",
        "policy_drift_status", "compatibility", "migration_recommendation",
    )
    return {k: rec[k] for k in keys}


def _collect_existing_pin_drift(drift_report: dict[str, Any] | None) -> dict[str, Any]:
    if drift_report is None:
        return {
            "policy_evaluated": False, "drift_status": "not_evaluated",
            "pin_drift_entries": [], "pin_indeterminate_entries": [], "total_drift_count": 0,
            "note": "No intended policy or catalog supplied; drift evaluation skipped.",
        }
    pin_drifts = [
        {"repo": r["repo"], **d}
        for r in drift_report.get("repositories", [])
        for d in r.get("drift", [])
        if d.get("area") == "pins"
    ]
    pin_indets = [
        {"repo": r["repo"], **u}
        for r in drift_report.get("repositories", [])
        for u in r.get("indeterminate", [])
        if u.get("area") == "pins"
    ]
    return {
        "policy_evaluated": True, "drift_status": drift_report["status"],
        "pin_drift_entries": pin_drifts, "pin_indeterminate_entries": pin_indets,
        "total_drift_count": drift_report["summary"]["drift_count"],
        "note": "Reused verbatim from report-drift.py; favorable compatibility never suppresses policy drift.",
    }


def _resolve_target_revision(target_rev: str | None, central: dict[str, Any], rev_source: Any) -> str | None:
    if target_rev:
        resolved = rev_source.resolve_rev(target_rev) if rev_source is not None else None
        return resolved or (target_rev if INV.SHA_RE.fullmatch(target_rev) else None)
    raw_head = central.get("head_sha")
    if isinstance(raw_head, str) and INV.SHA_RE.fullmatch(raw_head):
        return raw_head
    return None


def _sanitize_retired_entry(
    repo: str,
    is_archived: bool,
    catalog_entry: dict[str, Any] | None,
    public_scope: bool,
    public_inventory_slugs: set[str],
) -> dict[str, Any]:
    if not public_scope:
        return dict(catalog_entry) if catalog_entry is not None else {"repo": repo, "reason": "archived"}
    sanitized: dict[str, Any] = {"repo": repo, "reason": "archived" if is_archived else "retired"}
    if catalog_entry and "replaced_by" in catalog_entry:
        rep = str(catalog_entry["replaced_by"])
        if rep.lower() in public_inventory_slugs:
            sanitized["replaced_by"] = rep
        else:
            sanitized["replaced_by_redacted"] = True
    return sanitized


def _evaluate_repo_record(
    *,
    record: dict[str, Any],
    repo_categories: dict[str, str],
    retired_map: dict[str, dict[str, Any]],
    policy_repos: dict[str, Any],
    policy_present: bool,
    effective_drift: dict[str, Any] | None,
    validated_compat: dict[str, Any] | None,
    rev_source: Any,
    resolved_target_sha: str | None,
    source_head_unknown: bool,
    public_scope: bool,
    public_inventory_slugs: set[str],
    callers_out: list[dict[str, Any]],
    unavailable: list[dict[str, Any]],
    retired_observed: list[dict[str, Any]],
    unmanaged_observed: list[str],
) -> None:
    repo, slug = record["repo"], record["repo"].lower()
    is_archived = record.get("is_archived") is True
    is_retired = slug in retired_map or is_archived
    if is_retired:
        category = "retired"
        retired_observed.append(
            _sanitize_retired_entry(repo, is_archived, retired_map.get(slug), public_scope, public_inventory_slugs)
        )
    elif slug in repo_categories:
        category = repo_categories[slug]
    elif policy_present and slug in policy_repos:
        category = "enrolled"
    else:
        category = "unmanaged"
        if policy_present:
            unmanaged_observed.append(repo)

    workflows = record.get("workflows") if isinstance(record.get("workflows"), dict) else None
    if workflows is None:
        unavailable.append({"repo": repo, "reason": "missing_workflows_section", "detail": "Inventory record omits workflows."})
        return
    if workflows.get("complete") is not True:
        unavailable.append(
            {
                "repo": repo,
                "reason": "workflows_inaccessible" if workflows.get("files_status") != "known" else "workflows_incomplete",
                "parse_errors": workflows.get("parse_errors") if isinstance(workflows.get("parse_errors"), list) else [],
            }
        )
    raw_callers = workflows.get("reusable_callers")
    if not isinstance(raw_callers, list):
        unavailable.append({"repo": repo, "reason": "missing_reusable_callers", "detail": "Inventory record omits workflows.reusable_callers list."})
        return

    actions_perms = workflows.get("actions_permissions") if isinstance(workflows.get("actions_permissions"), dict) else {}
    default_wf_perms = actions_perms.get("default_workflow_permissions", "unknown")
    repo_policy = policy_repos.get(slug) if not is_retired else None

    sorted_callers = sorted(
        (c for c in raw_callers if isinstance(c, dict)),
        key=lambda c: (str(c.get("caller_file") or ""), str(c.get("job") or ""), str(c.get("target_workflow") or ""), str(c.get("uses") or c.get("ref") or "")),
    )
    invalid_entries = sum(1 for c in raw_callers if not isinstance(c, dict))
    if invalid_entries:
        unavailable.append({"repo": repo, "reason": "malformed_caller_entries", "count": invalid_entries})

    for caller in sorted_callers:
        approval, drift_status = _lookup_policy_drift_for_caller(
            effective_drift, repo, caller, repo_policy, is_retired, source_head_unknown
        )
        rec = _build_base_caller_record(repo, category, caller, resolved_target_sha, approval, drift_status)
        if not _evaluate_non_sha_caller(
            rec, caller, repo_policy, is_retired,
            default_workflow_permissions=default_wf_perms,
            compat_catalog=validated_compat, rev_source=rev_source, target_sha=resolved_target_sha,
        ):
            _evaluate_sha_caller(
                rec=rec, caller=caller, default_workflow_permissions=default_wf_perms,
                compat_catalog=validated_compat, rev_source=rev_source, target_sha=resolved_target_sha, is_retired=is_retired,
            )
        rec["uncertainty"] = _dedupe_uncertainty(rec["uncertainty"])
        callers_out.append(rec)


def _build_sections_and_summary(
    callers_out: list[dict[str, Any]], unavailable: list[dict[str, Any]], effective_drift: dict[str, Any] | None, repo_count: int
) -> tuple[str, dict[str, Any], dict[str, Any]]:
    by_rec = {k: 0 for k in RECOMMENDATION_VALUES}
    by_compat = {k: 0 for k in COMPATIBILITY_VALUES}
    buckets: dict[str, list[dict[str, Any]]] = {
        "actionable": [], "unverified": [], "informational": [], "supported": [], "not_applicable": [],
    }
    for rec in callers_out:
        r_key, c_key = rec["migration_recommendation"], rec["compatibility"]
        by_rec[r_key] = by_rec.get(r_key, 0) + 1
        by_compat[c_key] = by_compat.get(c_key, 0) + 1
        item = _section_item(rec)
        if r_key in ("migration_required", "review_required_before_migration"):
            buckets["actionable"].append(item)
        elif r_key == "unknown_insufficient_evidence":
            buckets["unverified"].append(item)
        elif r_key == "optional_upgrade":
            buckets["informational"].append(item)
        elif r_key == "keep_pin":
            buckets["supported"].append(item)
        else:
            buckets["not_applicable"].append(item)

    existing_pin_drift = _collect_existing_pin_drift(effective_drift)
    if by_rec["migration_required"] > 0:
        overall_status = "action_required"
    elif by_rec["review_required_before_migration"] > 0:
        overall_status = "review_required"
    elif by_rec["unknown_insufficient_evidence"] > 0 or unavailable:
        overall_status = "unknown"
    elif by_rec["optional_upgrade"] > 0:
        overall_status = "optional_updates"
    else:
        overall_status = "clean"

    summary = {
        "repositories_evaluated": repo_count,
        "callers_evaluated": len(callers_out),
        "by_recommendation": by_rec,
        "by_compatibility": by_compat,
        "actionable_count": len(buckets["actionable"]),
        "informational_count": len(buckets["informational"]),
        "unverified_count": len(buckets["unverified"]),
        "intentionally_supported_count": sum(1 for c in callers_out if c["intentionally_supported_revision"]),
        "unchanged_workflow_count": by_compat["compatible_unchanged"],
        "policy_pin_drift_count": len(existing_pin_drift["pin_drift_entries"]),
        "unavailable_or_inaccessible_count": len(unavailable),
    }
    sections = {
        "actionable_migrations": buckets["actionable"],
        "unverified_compatibility": buckets["unverified"],
        "informational_differences": buckets["informational"],
        "intentionally_supported_revisions": buckets["supported"],
        "existing_policy_drift": existing_pin_drift,
        "not_applicable": buckets["not_applicable"],
        "unavailable_or_inaccessible": unavailable,
    }
    return overall_status, summary, sections


def evaluate_workflow_compatibility(
    inventory: dict[str, Any],
    *,
    compatibility_catalog: dict[str, Any] | None = None,
    policy: dict[str, Any] | None = None,
    policy_catalog: dict[str, Any] | None = None,
    drift_report: dict[str, Any] | None = None,
    rev_source: Any = None,
    target_rev: str | None = None,
    inventory_source: str = "provided_snapshot",
    evaluated_at: str | None = None,
) -> dict[str, Any]:
    """Evaluate reusable workflow compatibility for all callers in an inventory."""
    if inventory_source not in SOURCE_KINDS:
        raise ValueError("Unsupported inventory_source classification")
    validated_inv = DR.validate_inventory(inventory)
    validated_compat = validate_compatibility_catalog(compatibility_catalog) if compatibility_catalog is not None else None
    if policy is not None and policy_catalog is not None:
        raise ValueError("policy and policy_catalog are mutually exclusive")

    repo_categories: dict[str, str] = {}
    retired_map: dict[str, dict[str, Any]] = {}
    validated_policy: dict[str, Any] | None = None
    if policy_catalog is not None:
        validated_policy, repo_categories, retired_map = _extract_catalog_metadata(policy_catalog)
    elif policy is not None:
        validated_policy = DR.validate_policy(policy)

    effective_drift = drift_report
    if effective_drift is None and validated_policy is not None:
        effective_drift = DR.evaluate_drift(validated_inv, validated_policy, evaluated_at=evaluated_at)

    central = validated_inv.get("central_review") if isinstance(validated_inv.get("central_review"), dict) else {}
    source_repo = (
        (validated_compat["source_repo"] if validated_compat else None)
        or (central.get("source_repo") if isinstance(central.get("source_repo"), str) else None)
        or f"{validated_inv.get('owner', INV.DEFAULT_OWNER)}/.github"
    )
    resolved_target_sha = _resolve_target_revision(target_rev, central, rev_source)
    source_head_unknown = central.get("head_sha") in (None, "", "unknown")
    policy_repos = validated_policy["repositories"] if validated_policy else {}
    public_scope = validated_inv.get("scope") == "public-participating"

    callers_out: list[dict[str, Any]] = []
    unavailable: list[dict[str, Any]] = []
    retired_observed: list[dict[str, Any]] = []
    unmanaged_observed: list[str] = []

    seen_repo_slugs: set[str] = set()
    sorted_records = sorted(validated_inv["repositories"], key=lambda r: r["repo"].lower())
    public_inventory_slugs = {
        r["repo"].lower()
        for r in sorted_records
        if isinstance(r.get("visibility"), str) and r["visibility"].strip().lower() == "public"
    }
    for record in sorted_records:
        slug = record["repo"].lower()
        if slug in seen_repo_slugs:
            raise ValueError("inventory contains duplicate repository entry")
        seen_repo_slugs.add(slug)
        _evaluate_repo_record(
            record=record, repo_categories=repo_categories, retired_map=retired_map,
            policy_repos=policy_repos, policy_present=validated_policy is not None,
            effective_drift=effective_drift, validated_compat=validated_compat, rev_source=rev_source,
            resolved_target_sha=resolved_target_sha, source_head_unknown=source_head_unknown,
            public_scope=public_scope, public_inventory_slugs=public_inventory_slugs,
            callers_out=callers_out, unavailable=unavailable,
            retired_observed=retired_observed, unmanaged_observed=unmanaged_observed,
        )

    for missing in (effective_drift.get("missing_repositories", []) if effective_drift is not None else ()):
        is_redacted = public_scope or bool(missing.get("redacted"))
        unavailable.append({"repo": "<redacted>" if is_redacted else missing["repo"], "reason": missing.get("reason", "not_in_inventory"), **({"redacted": True} if is_redacted else {})})

    for disc_u in validated_inv.get("discovery_unknowns", []):
        if isinstance(disc_u, dict) and str(disc_u.get("field") or "").startswith(("repo.", "owner_repos", "discovery.")):
            unavailable.append({"repo": "<redacted>" if public_scope else str(disc_u.get("field")), "reason": str(disc_u.get("reason") or "discovery_error"), **({"redacted": True} if public_scope else {})})

    overall_status, summary, sections = _build_sections_and_summary(callers_out, unavailable, effective_drift, len(sorted_records))
    return {
        "schema_version": SCHEMA_VERSION,
        "evaluated_at": evaluated_at or datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "inventory_source": inventory_source,
        "inventory_generated_at": validated_inv.get("generated_at"),
        "inventory_scope": validated_inv.get("scope"),
        "source_repo": source_repo,
        "target_revision": resolved_target_sha or "unknown",
        "compatibility_catalog_id": validated_compat["catalog_id"] if validated_compat else None,
        "compatibility_catalog_digest": catalog_digest(validated_compat) if validated_compat else None,
        "policy_id": (validated_policy.get("policy_id") or "unnamed") if validated_policy else None,
        "policy_digest": DR.policy_digest(validated_policy) if validated_policy else None,
        "status": overall_status,
        "summary": summary,
        "sections": sections,
        "callers": callers_out,
        "retired_repositories_observed": sorted(retired_observed, key=lambda r: r["repo"].lower()),
        "unmanaged_repositories_observed": sorted(unmanaged_observed, key=str.lower),
    }


def validate_catalog_against_revisions(catalog: dict[str, Any], rev_source: Any, target_rev: str | None = None) -> list[str]:
    """Validate that declared commit SHAs and workflow paths exist in the revision source."""
    errors: list[str] = []
    target_sha = rev_source.resolve_rev(target_rev) if target_rev else rev_source.resolve_rev("HEAD")
    if not target_sha:
        label = target_rev or "HEAD"
        errors.append(f"target revision '{label}' could not be resolved")
    for wf_name, spec in catalog["workflows"].items():
        if target_sha:
            if rev_source.get_blob_sha(target_sha, spec["path"]) is None:
                errors.append(f"{wf_name}: workflow path '{spec['path']}' not found at target {target_sha[:12]}")
            for dep in spec["dependencies"]:
                if rev_source.get_blob_sha(target_sha, dep) is None:
                    errors.append(f"{wf_name}: dependency path '{dep}' not found at target {target_sha[:12]}")
        assessed = spec.get("assessed_through")
        if assessed and not rev_source.has_commit(assessed):
            errors.append(f"{wf_name}: assessed_through commit {assessed} not found")
        for sup in spec["supported_revisions"]:
            if not rev_source.has_commit(sup["commit_sha"]):
                errors.append(f"{wf_name}: supported_revisions commit {sup['commit_sha']} not found")
        for change in spec["changes"]:
            csha = change["commit_sha"]
            if not rev_source.has_commit(csha):
                errors.append(f"{wf_name}: change '{change['id']}' commit {csha} not found")
            elif assessed and rev_source.has_commit(assessed):
                anc = rev_source.is_ancestor(csha, assessed)
                if anc is not True:
                    errors.append(f"{wf_name}: change '{change['id']}' commit {csha[:12]} is not an ancestor of assessed_through {assessed[:12]}")
    return errors


def _audit_workflow_interval(
    wf_name: str, spec: dict[str, Any], rev_source: Any, target_sha: str | None
) -> tuple[dict[str, Any], list[str]]:
    paths = [spec["path"], *spec["dependencies"]]
    declared = {c["commit_sha"] for c in spec["changes"]}
    assessed = spec.get("assessed_through")
    errors: list[str] = []

    assessed_ok = assessed is not None and rev_source.has_commit(assessed)
    unclassified_in_window: list[str] | None = [] if assessed is None else None
    if assessed is not None:
        if not assessed_ok:
            errors.append(f"{wf_name}: assessed_through commit {assessed} unavailable for assessment audit")
        else:
            through_commits = rev_source.list_all_touching_commits(assessed, paths)
            if through_commits is None:
                errors.append(f"{wf_name}: failed to enumerate commit history through assessed_through {assessed[:12]}")
            else:
                unclassified_in_window = [sha for sha in through_commits if sha not in declared]

    after_commits: list[str] | None = None
    if not target_sha or not rev_source.has_commit(target_sha):
        errors.append(f"{wf_name}: target revision unavailable for assessment audit")
    elif assessed is None:
        all_commits = rev_source.list_all_touching_commits(target_sha, paths)
        if all_commits is None:
            errors.append(f"{wf_name}: failed to enumerate commit history at target {target_sha[:12]}")
        else:
            after_commits = [sha for sha in all_commits if sha not in declared]
    elif assessed_ok:
        delta = rev_source.list_touching_commits(assessed, target_sha, paths)
        if delta is None:
            errors.append(f"{wf_name}: failed to enumerate commit history after assessed_through {assessed[:12]}")
        else:
            after_commits = [sha for sha in delta if sha not in declared]

    entry = {
        "assessed_through": assessed,
        "complete": (unclassified_in_window is not None) and (after_commits is not None),
        "declared_change_count": len(declared),
        "unclassified_commits_in_assessed_window": unclassified_in_window,
        "unassessed_commits_after_assessed_through": after_commits,
    }
    return entry, errors


def summarize_assessment_intervals(
    catalog: dict[str, Any], rev_source: Any, target_rev: str | None = None
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Enumerate unclassified commits up through assessed_through and unassessed commits after it.

    Returns (audit_map, errors); failed or shallow history queries stay None and emit errors rather than empty lists.
    """
    target_sha = rev_source.resolve_rev(target_rev) if target_rev else rev_source.resolve_rev("HEAD")
    is_shallow = callable(getattr(rev_source, "is_shallow", None)) and bool(rev_source.is_shallow())
    if is_shallow:
        shallow_audit = {
            wf_name: {
                "assessed_through": spec.get("assessed_through"),
                "complete": False,
                "declared_change_count": len({c["commit_sha"] for c in spec["changes"]}),
                "unclassified_commits_in_assessed_window": None,
                "unassessed_commits_after_assessed_through": None,
            }
            for wf_name, spec in catalog["workflows"].items()
        }
        return shallow_audit, ["repository is a shallow clone; full Git history is required for assessment audit"]

    audit: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    for wf_name, spec in catalog["workflows"].items():
        entry, wf_errors = _audit_workflow_interval(wf_name, spec, rev_source, target_sha)
        audit[wf_name] = entry
        errors.extend(wf_errors)
    return audit, errors


def _short_ref(rec: dict[str, Any]) -> str:
    if rec["resolved_revision"]:
        return rec["resolved_revision"][:8]
    return "local" if rec["ref_kind"] == "local" else str(rec["configured_ref"] or "unknown")


def _escape_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _append_actionable_markdown(lines: list[str], h2: str, callers: list[dict[str, Any]]) -> None:
    actionable = [c for c in callers if c["migration_recommendation"] in ("migration_required", "review_required_before_migration")]
    if not actionable:
        return
    lines.extend(["", f"{h2} Actionable migration requirements", ""])
    for rec in actionable:
        rec_target = (
            f"`{rec['recommended_target_revision'][:12]}`"
            if rec.get("recommended_target_revision")
            else "none (select a supported target)"
        )
        lines.append(
            f"- **`{rec['repo']}`** `{rec['caller_file']}` (`{rec['job']}` -> `{rec['target_workflow']}@{_short_ref(rec)}`): "
            f"`{rec['migration_recommendation']}` (`{rec['compatibility']}`, recommended target {rec_target}, "
            f"last content change `{str(rec['relevant_source_revision'])[:12]}`)"
        )
        for diff in rec["interface_differences"]:
            if diff["severity"] in ("breaking", "unverified_breaking", "review"):
                lines.append(f"  - Interface ({diff['severity']}): `{diff['kind']}`: {diff['detail']}")
        for ch in rec["relevant_behavior_changes"]:
            lines.append(f"  - Change (`{ch['id']}`, `{ch['impact']}`): {ch['summary']}")
        if rec["known_prerequisites"]:
            lines.append(f"  - Prerequisites: {'; '.join(rec['known_prerequisites'])}")
        if rec["evidence_references"]:
            evidence_str = ", ".join(f"`{e}`" for e in rec["evidence_references"])
            lines.append(f"  - Evidence: {evidence_str}")
        if rec["uncertainty"]:
            codes_str = ", ".join(f"`{u['code']}`" for u in rec["uncertainty"])
            lines.append(f"  - Uncertainty: {codes_str}")


def _append_secondary_markdown(lines: list[str], h2: str, report: dict[str, Any]) -> None:
    callers = report["callers"]
    unverified = [c for c in callers if c["migration_recommendation"] == "unknown_insufficient_evidence"]
    unavail = report["sections"]["unavailable_or_inaccessible"]
    if unverified or unavail:
        lines.extend(["", f"{h2} Unverified compatibility and unavailable state", ""])
        for rec in unverified:
            reasons = "; ".join(f"`{u['code']}` ({u['detail']})" for u in rec["uncertainty"]) or "`insufficient_evidence`"
            lines.append(f"- **`{rec['repo']}`** `{rec['caller_file']}` (`{rec['job']}` -> `{rec['target_workflow']}@{_short_ref(rec)}`): {reasons}")
        for item in unavail:
            suffix = " (identifier redacted in public scope)" if item.get("redacted") else ""
            lines.append(f"- **`{item['repo']}`**: `{item['reason']}`{suffix}")

    optional = [c for c in callers if c["migration_recommendation"] == "optional_upgrade"]
    if optional:
        lines.extend(["", f"{h2} Informational differences (optional upgrades)", ""])
        for rec in optional:
            summaries = "; ".join(f"`{c['id']}`: {c['summary']}" for c in rec["relevant_behavior_changes"]) or "; ".join(rec["known_prerequisites"])
            lines.append(f"- **`{rec['repo']}`** `{rec['caller_file']}` (`{rec['job']}` -> `{rec['target_workflow']}@{_short_ref(rec)}`): {summaries}")

    keep = [c for c in callers if c["migration_recommendation"] == "keep_pin"]
    if keep:
        lines.extend(["", f"{h2} Intentionally supported and unchanged pins", ""])
        for rec in keep:
            tags = [f"compatibility=`{rec['compatibility']}`", f"freshness=`{rec['revision_freshness']}`"]
            if rec["intentionally_supported_revision"]:
                tags.append("intentionally_supported=`true`")
            if rec["policy_approval_status"] == "approved_exception":
                tags.append("policy=`approved_exception`")
            lines.append(f"- **`{rec['repo']}`** `{rec['caller_file']}` (`{rec['job']}` -> `{rec['target_workflow']}@{_short_ref(rec)}`): {', '.join(tags)}")

    pin_drift = report["sections"]["existing_policy_drift"]
    if pin_drift["policy_evaluated"]:
        lines.extend(["", f"{h2} Existing policy drift (reused from report-drift.py)", ""])
        lines.append(
            f"- Overall drift status: `{pin_drift['drift_status']}` "
            f"(pin drift entries={len(pin_drift['pin_drift_entries'])}, "
            f"pin indeterminate={len(pin_drift['pin_indeterminate_entries'])}, "
            f"total drift entries={pin_drift['total_drift_count']}). {pin_drift['note']}"
        )

    na_recs = [c for c in callers if c["migration_recommendation"] == "not_applicable"]
    if na_recs:
        lines.extend(["", f"{h2} Not applicable", ""])
        for rec in na_recs:
            reason = (
                "retired repository" if rec["repository_category"] == "retired"
                else (f"inactive ({rec['inactive_reason'] or 'disabled'})" if (rec["job_disabled"] or rec["executable"] is False) else "local reusable workflow")
            )
            lines.append(f"- **`{rec['repo']}`** `{rec['caller_file']}` (`{rec['job']}` -> `{rec['target_workflow']}`): {reason}")


def format_markdown(report: dict[str, Any], *, heading_level: int = 1) -> str:
    """Render a concise human-readable Markdown summary."""
    h1, h2 = "#" * heading_level, "#" * (heading_level + 1)
    summary, by_rec = report["summary"], report["summary"]["by_recommendation"]
    target_short = report["target_revision"][:12] if report["target_revision"] != "unknown" else "unknown"

    lines = [
        f"{h1} Workflow Revision Compatibility Report",
        "",
        f"- **Status:** `{report['status']}` | **Source:** `{report['inventory_source']}` | **Scope:** `{report['inventory_scope']}` | **Target (`{report['source_repo']}`):** `{target_short}`",
        f"- **Compatibility catalog:** `{report['compatibility_catalog_id'] or 'none'}` (`{report['compatibility_catalog_digest'] or 'none'}`) | **Policy:** `{report['policy_id'] or 'none'}` (`{report['policy_digest'] or 'none'}`)",
        f"- **Callers evaluated:** {summary['callers_evaluated']} across {summary['repositories_evaluated']} repositories "
        f"(migration_required={by_rec['migration_required']}, review_required={by_rec['review_required_before_migration']}, "
        f"unknown={by_rec['unknown_insufficient_evidence']}, optional_upgrade={by_rec['optional_upgrade']}, "
        f"keep_pin={by_rec['keep_pin']}, not_applicable={by_rec['not_applicable']}; "
        f"policy_pin_drift={summary['policy_pin_drift_count']}, unavailable={summary['unavailable_or_inaccessible_count']})",
        "",
        "| Repository | Category | Caller (job) | Target workflow | Pin | Freshness | Policy / Drift | Compatibility | Recommendation |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for rec in report["callers"]:
        caller_label = f"`{rec['caller_file']}` (`{rec['job']}`)"
        if rec["job_disabled"] or rec["executable"] is False:
            caller_label += f" [inactive:{rec['inactive_reason'] or 'disabled'}]"
        row = [
            f"`{rec['repo']}`", f"`{rec['repository_category']}`", caller_label, f"`{rec['target_workflow']}`",
            f"`{_short_ref(rec)}` ({rec['effective_pin_status']})", f"`{rec['revision_freshness']}`",
            f"`{rec['policy_approval_status']}` / `{rec['policy_drift_status']}`",
            f"`{rec['compatibility']}`", f"**`{rec['migration_recommendation']}`**",
        ]
        lines.append("| " + " | ".join(_escape_cell(cell) for cell in row) + " |")

    _append_actionable_markdown(lines, h2, report["callers"])
    _append_secondary_markdown(lines, h2, report)
    return "\n".join(lines).rstrip() + "\n"


def _resolve_repo_root(raw_root: str | None) -> Path:
    checkout_root = Path(__file__).resolve().parents[1]
    if raw_root is None:
        return checkout_root
    if not isinstance(raw_root, str) or not raw_root or "\x00" in raw_root:
        raise ValueError("Invalid --repo-root value")
    resolved = os.path.realpath(raw_root)
    allowed_roots = (os.path.realpath(os.getcwd()), os.path.realpath(str(checkout_root)), os.path.realpath(DR.tempfile.gettempdir()))
    if not any(resolved == root or resolved.startswith(root + os.sep) for root in allowed_roots):
        raise ValueError("--repo-root must reside within the working directory, checkout, or temporary directory")
    if not os.path.isdir(resolved):
        raise ValueError("--repo-root must be an existing directory")
    return Path(resolved)


def _load_inventory_from_args(args: argparse.Namespace) -> tuple[dict[str, Any], str]:
    if args.inventory:
        inventory = DR._decode_json_no_duplicates(DR._read_input_text(args.inventory), label="inventory")
        source_kind = "provided_snapshot"
    elif args.stdin_snapshot:
        snapshot = DR._decode_json_no_duplicates(sys.stdin.read(), label="snapshot")
        if not isinstance(snapshot, dict):
            raise ValueError("snapshot must be a JSON object")
        inventory = INV.collect_inventory(INV.SnapshotClient(snapshot), owner=args.owner, repos=args.repo or None, scope=args.scope)
        source_kind = "synthetic_fixture"
    else:
        inventory = INV.collect_inventory(INV.GhApiClient(), owner=args.owner, repos=args.repo or None, scope=args.scope)
        source_kind = "observed_deployed_state"
    if not isinstance(inventory, dict):
        raise ValueError("inventory must be a JSON object")
    DR._validate_inventory_scope(inventory, args.scope)
    return inventory, source_kind


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compatibility", default=None, help="Path to workflow compatibility catalog JSON")
    parser.add_argument("--catalog", default=None, help="Path to intended policy catalog JSON (mutually exclusive with --policy)")
    parser.add_argument("--policy", default=None, help="Path to materialized report-drift policy JSON (mutually exclusive with --catalog)")
    parser.add_argument("--inventory", default=None, help="Path to inventory-rules.py JSON output (skips GitHub API collection)")
    parser.add_argument("--stdin-snapshot", action="store_true", help="Read offline raw API snapshot JSON from stdin")
    parser.add_argument("--revision-snapshot", default=None, help="Path to offline revision DAG snapshot JSON")
    parser.add_argument("--repo-root", default=None, help="Path to local checkout of the central workflows repository")
    parser.add_argument("--target-rev", default=None, help="Explicit target revision/commit SHA in the central repository")
    parser.add_argument("--source-kind", choices=SOURCE_KINDS, default=None, help="Observation source classification")
    parser.add_argument("--owner", default=INV.DEFAULT_OWNER, help=f"GitHub owner/org (default: {INV.DEFAULT_OWNER})")
    parser.add_argument("--repo", action="append", default=[], help="Explicit <owner>/<repo> to inventory (repeatable)")
    parser.add_argument("--scope", choices=("participating", "public-participating", "all"), default="participating", help="Visibility/participation scope")
    parser.add_argument("--format", choices=("json", "markdown"), default="json", help="Output format (default: json)")
    parser.add_argument("--validate-only", action="store_true", help="Validate --compatibility catalog schema and revision references")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if not INV.OWNER_RE.fullmatch(args.owner):
        parser.error("Invalid --owner value")
    for slug in args.repo:
        if not INV.REPO_SLUG_RE.fullmatch(slug) or slug.endswith(("/.", "/..")):
            parser.error("Invalid --repo value: expected <owner>/<repo>")
    if args.inventory and args.stdin_snapshot:
        parser.error("--inventory and --stdin-snapshot are mutually exclusive")
    if args.catalog and args.policy:
        parser.error("--catalog and --policy are mutually exclusive")
    if args.validate_only and not args.compatibility:
        parser.error("--validate-only requires --compatibility")

    try:
        compat_raw = (
            DR._decode_json_no_duplicates(DR._read_input_text(args.compatibility), label="compatibility catalog")
            if args.compatibility
            else None
        )
        rev_source: Any = (
            SnapshotRevisionSource(DR._decode_json_no_duplicates(DR._read_input_text(args.revision_snapshot), label="revision snapshot"))
            if args.revision_snapshot
            else GitRevisionSource(_resolve_repo_root(args.repo_root))
        )
        if args.validate_only:
            validated = validate_compatibility_catalog(compat_raw)
            git_errors = validate_catalog_against_revisions(validated, rev_source, target_rev=args.target_rev)
            audit, audit_errors = summarize_assessment_intervals(validated, rev_source, target_rev=args.target_rev)
            all_errors = [*git_errors, *[err for err in audit_errors if err not in git_errors]]
            if all_errors:
                for err in all_errors:
                    sys.stderr.write(f"ERROR: {INV.sanitize_detail(err)}\n")
                return 1
            payload = {
                "valid": True,
                "catalog_id": validated["catalog_id"],
                "digest": catalog_digest(validated),
                "workflows": sorted(validated["workflows"]),
                "assessment_audit": audit,
            }
            sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            return 0

        policy_catalog_raw = DR._decode_json_no_duplicates(DR._read_input_text(args.catalog), label="catalog") if args.catalog else None
        policy_raw = DR._decode_json_no_duplicates(DR._read_input_text(args.policy), label="policy") if args.policy else None
        inventory, default_source_kind = _load_inventory_from_args(args)

        report = evaluate_workflow_compatibility(
            inventory,
            compatibility_catalog=compat_raw,
            policy=policy_raw,
            policy_catalog=policy_catalog_raw,
            rev_source=rev_source,
            target_rev=args.target_rev,
            inventory_source=args.source_kind or default_source_kind,
        )
    except (DR.DuplicateKeyError, CompatibilityCatalogError, RP.CatalogError, DR.PolicyError, ValueError, OSError) as exc:
        sys.stderr.write(f"ERROR: {INV.sanitize_detail(str(exc)) or 'invalid input'}\n")
        return 1

    sys.stdout.write(format_markdown(report) if args.format == "markdown" else json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
