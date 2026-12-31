#!/usr/bin/env python3
"""Resolve repository category defaults and explicit exceptions into an
intended per-repository policy document (item 1.2).

The catalog defines canonical defaults for infrastructure, applications,
extensions, research, profile, and retired repositories. Only repositories
explicitly listed under ``repositories`` are materialized into the strict
``schema_version: 1`` policy consumed by ``scripts/report-drift.py``. Category
defaults never enroll repositories implicitly. Repositories listed under
``retired_repositories`` are represented explicitly but are never materialized
as active policy entries.

The resolver is read-only and offline: it never calls GitHub and never mutates
repository settings.
"""

from __future__ import annotations

import argparse
import copy
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any


SCHEMA_VERSION = 1
CATEGORY_NAMES = (
    "infrastructure",
    "applications",
    "extensions",
    "research",
    "profile",
    "retired",
)
ACTIVE_CATEGORIES = frozenset(CATEGORY_NAMES) - {"retired"}
CATALOG_KEYS = frozenset(
    {"schema_version", "policy_id", "categories", "repositories", "retired_repositories"}
)
ACTIVE_CATEGORY_KEYS = frozenset({"description", "enrollment", "defaults"})
RETIRED_CATEGORY_KEYS = frozenset({"description", "enrollment"})
REPOSITORY_KEYS = frozenset({"category", "exceptions"})
RETIRED_REPOSITORY_KEYS = frozenset({"category", "reason", "replaced_by"})


class CatalogError(ValueError):
    """Raised when an intended-policy catalog violates the strict schema."""


def _load_drift_module():
    script_path = Path(__file__).resolve().parent / "report-drift.py"
    spec = importlib.util.spec_from_file_location("_mv2sa_report_drift_for_policy", script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load sibling module {script_path.name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


DR = _load_drift_module()
INV = DR.INV


def _require_mapping(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise CatalogError(f"{path} must be a JSON object")
    return value


def _reject_unknown_keys(mapping: dict[str, Any], allowed: frozenset[str], path: str) -> None:
    if any(key not in allowed for key in mapping):
        raise CatalogError(f"{path} contains unsupported key(s)")


def _require_printable_string(value: Any, path: str, *, max_len: int = 200) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > max_len
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        raise CatalogError(f"{path} must be a non-empty printable string")
    return value


def _require_repo_slug(value: Any, path: str) -> str:
    if (
        not isinstance(value, str)
        or not INV.REPO_SLUG_RE.fullmatch(value)
        or value.endswith(("/.", "/.."))
        or "/.." in value
    ):
        raise CatalogError(f"{path} must be a valid <owner>/<repo> slug")
    return value


def _validate_policy_subset(raw: Any, path: str) -> dict[str, Any]:
    try:
        return DR._validate_repo_policy(raw, path)
    except DR.PolicyError as exc:
        raise CatalogError(str(exc)) from exc


def _validate_gate_coherence(policy: dict[str, Any], path: str) -> None:
    checks = policy.get("checks")
    reviewers = policy.get("reviewers")
    if not isinstance(checks, dict) or not isinstance(reviewers, dict):
        return
    if "required_contexts" not in checks:
        return
    gate = reviewers.get("review_gate")
    if not isinstance(gate, dict) or "effective_mode" not in gate:
        return
    context_requires_gate = "mv2sa/review-gate" in checks["required_contexts"]
    mode = gate["effective_mode"]
    if mode in {"required", "required_without_emitter"} and not context_requires_gate:
        raise CatalogError(
            f"{path} review_gate.effective_mode requires mv2sa/review-gate in required_contexts"
        )
    if mode in {"advisory", "disabled"} and context_requires_gate:
        raise CatalogError(
            f"{path} review_gate.effective_mode conflicts with mv2sa/review-gate in required_contexts"
        )


def _validate_effective_policy(raw: Any, path: str) -> dict[str, Any]:
    policy = _validate_policy_subset(raw, path)
    _validate_gate_coherence(policy, path)
    return policy


def _merge_policy(base: dict[str, Any], override: dict[str, Any], path: str) -> dict[str, Any]:
    merged: dict[str, Any] = {key: copy.deepcopy(value) for key, value in base.items()}
    for key, value in override.items():
        if value is None:
            if key not in merged:
                raise CatalogError(f"{path} removes a field that is not inherited")
            del merged[key]
            continue
        if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
            merged[key] = _merge_policy(merged[key], value, path)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def _validate_categories(raw: Any) -> dict[str, dict[str, Any]]:
    categories = _require_mapping(raw, "categories")
    _reject_unknown_keys(categories, frozenset(CATEGORY_NAMES), "categories")
    if set(categories) != set(CATEGORY_NAMES):
        raise CatalogError("categories must define exactly the six canonical repository categories")

    normalized: dict[str, dict[str, Any]] = {}
    for name in CATEGORY_NAMES:
        path = f"categories.{name}"
        entry = _require_mapping(categories[name], path)
        if name == "retired":
            _reject_unknown_keys(entry, RETIRED_CATEGORY_KEYS, path)
            if entry.get("enrollment") != "excluded":
                raise CatalogError(f'{path}.enrollment must be "excluded" for retired repositories')
            normalized[name] = {
                "description": _require_printable_string(
                    entry.get("description"), f"{path}.description", max_len=240
                ),
                "enrollment": "excluded",
            }
            continue

        _reject_unknown_keys(entry, ACTIVE_CATEGORY_KEYS, path)
        if entry.get("enrollment") != "active":
            raise CatalogError(f'{path}.enrollment must be "active"')
        description = _require_printable_string(
            entry.get("description"), f"{path}.description", max_len=240
        )
        if "defaults" not in entry:
            raise CatalogError(f"{path}.defaults is required for active categories")
        normalized[name] = {
            "description": description,
            "enrollment": "active",
            "defaults": _validate_effective_policy(entry["defaults"], f"{path}.defaults"),
        }
    return normalized


def materialize_catalog(catalog: Any) -> dict[str, Any]:
    """Validate a policy catalog and return the explicit report-drift policy."""
    mapping = _require_mapping(catalog, "catalog")
    _reject_unknown_keys(mapping, CATALOG_KEYS, "catalog")
    version = mapping.get("schema_version")
    if not isinstance(version, int) or isinstance(version, bool) or version != SCHEMA_VERSION:
        raise CatalogError(f"schema_version must be {SCHEMA_VERSION}")

    policy_id = _require_printable_string(mapping.get("policy_id"), "policy_id", max_len=81)
    if not DR.TOKEN_RE.fullmatch(policy_id):
        raise CatalogError("policy_id has an invalid format")

    categories = _validate_categories(mapping.get("categories"))
    repositories = _require_mapping(mapping.get("repositories"), "repositories")
    retired_repositories = _require_mapping(
        mapping.get("retired_repositories", {}), "retired_repositories"
    )

    seen_keys: set[str] = set()
    active_policies: dict[str, dict[str, Any]] = {}
    for index, (raw_slug, raw_entry) in enumerate(repositories.items()):
        path = f"repositories[{index}]"
        slug = _require_repo_slug(raw_slug, f"{path} key")
        key = slug.lower()
        if key in seen_keys:
            raise CatalogError("repositories contains duplicate repository keys")
        seen_keys.add(key)

        entry = _require_mapping(raw_entry, path)
        _reject_unknown_keys(entry, REPOSITORY_KEYS, path)
        category = entry.get("category")
        if not isinstance(category, str) or category not in ACTIVE_CATEGORIES:
            raise CatalogError(f"{path}.category must name an active repository category")
        exceptions = entry.get("exceptions", {})
        if not isinstance(exceptions, dict):
            raise CatalogError(f"{path}.exceptions must be a JSON object")
        merged = _merge_policy(categories[category]["defaults"], exceptions, f"{path}.exceptions")
        active_policies[key] = _validate_effective_policy(merged, path)

    retired_keys: set[str] = set()
    for index, (raw_slug, raw_entry) in enumerate(retired_repositories.items()):
        path = f"retired_repositories[{index}]"
        slug = _require_repo_slug(raw_slug, f"{path} key")
        key = slug.lower()
        if key in seen_keys or key in retired_keys:
            raise CatalogError(
                "retired_repositories contains a duplicate or actively enrolled repository key"
            )
        retired_keys.add(key)

        entry = _require_mapping(raw_entry, path)
        _reject_unknown_keys(entry, RETIRED_REPOSITORY_KEYS, path)
        if entry.get("category") != "retired":
            raise CatalogError(f'{path}.category must be "retired"')
        _require_printable_string(entry.get("reason"), f"{path}.reason")
        if "replaced_by" in entry:
            _require_repo_slug(entry["replaced_by"], f"{path}.replaced_by")

    policy = {
        "schema_version": SCHEMA_VERSION,
        "policy_id": policy_id,
        "repositories": active_policies,
    }
    try:
        return DR.validate_policy(policy)
    except DR.PolicyError as exc:
        raise CatalogError(str(exc)) from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", required=True, help="Path to the intended policy catalog JSON")
    args = parser.parse_args(argv)

    try:
        raw_text = DR._read_input_text(args.catalog)
        raw_catalog = DR._decode_json_no_duplicates(raw_text, label="catalog")
        policy = materialize_catalog(raw_catalog)
    except DR.DuplicateKeyError as exc:
        detail = INV.sanitize_detail(str(exc)) or "duplicate catalog key"
        sys.stderr.write(f"ERROR: {detail}\n")
        return 1
    except OSError:
        sys.stderr.write("ERROR: unable to read catalog file\n")
        return 1
    except (CatalogError, DR.PolicyError, ValueError) as exc:
        detail = INV.sanitize_detail(str(exc)) or "invalid catalog"
        sys.stderr.write(f"ERROR: {detail}\n")
        return 1

    sys.stdout.write(json.dumps(policy, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
