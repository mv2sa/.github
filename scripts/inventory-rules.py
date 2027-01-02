#!/usr/bin/env python3
"""Read-only inventory of effective branch rules, checks, Copilot settings,
pinned workflow versions, provenance, and reviewer modes for participating
repositories.

Inaccessible settings (e.g., private repo rulesets on free plans, GitHub App
installations under a user PAT, UI-only Actions event policies, or dynamic
workflow expressions) are explicitly marked ``unknown`` with a structured
reason rather than coerced to ``false`` or omitted.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import math
import re
import subprocess
import sys
from typing import Any
from urllib.parse import quote

import yaml


SCHEMA_VERSION = 1
DEFAULT_OWNER = "mv2sa"
MAX_WORKFLOW_BYTES = 512 * 1024

OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]+$")
SAFE_API_PATH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./?=&%-]*$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
EXPR_RE = re.compile(r"\$\{\{.*?\}\}", re.DOTALL)
JOB_IF_FALSE_RE = re.compile(r"^\s*(?:\$\{\{\s*)?false(?:\s*\}\})?\s*$", re.IGNORECASE)
PATH_LEAK_RE = re.compile(r"(?:/Users/|/home/|[A-Za-z]:\\)[^\s\"']+")
TOKEN_LEAK_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")

CheckAppObservation = tuple[str, str, str, int, str]

# Canonical defaults from .github/workflows/pr-intake.yml and pr-review.yml.
PR_INTAKE_DEFAULTS: dict[str, Any] = {
    "require-issue": True,
    "block-on-missing-issue": True,
    "enable-review-gate": True,
    "provenance-only": False,
    "enable-provenance-gate": False,
    "provenance-enforcement": "strict",
    "provenance-scope": "maintainers",
    "review-bot-login": "",
}

PR_REVIEW_DEFAULTS: dict[str, Any] = {
    "rotate": False,
    "convergence-cap": 4,
    "enable-review-gate": True,
    "intake-workflow": "pr-intake.yml",
}

CENTRAL_VAR_NAMES = (
    "CENTRAL_REVIEW_ENABLED",
    "CENTRAL_REVIEW_APP_CLIENT_ID",
    "CENTRAL_REVIEW_REPOS",
    "CENTRAL_REVIEW_EXCLUDE_REPOS",
    "CENTRAL_REVIEW_ALLOW_PRIVATE",
    "CENTRAL_REVIEW_ENABLE_GATE",
    "CENTRAL_REVIEW_BENCHMARK_PCT",
    "PR_REVIEW_ROUTINE_MODELS",
    "PR_REVIEW_HIGH_MODELS",
    "PR_REVIEW_MODELS",
)

REPO_REVIEW_VAR_NAMES = (
    "PR_REVIEW_MODELS",
    "PR_REVIEW_DELTA_MODELS",
    "REVIEW_POLICY",
    "REVIEW_PILOT_PR",
)

VENDOR_ROOT_FILES = (
    ".coderabbit.yaml",
    ".coderabbit.yml",
    ".sourcery.yaml",
    ".sourcery.yml",
    "sonar-project.properties",
)


@dataclass(frozen=True)
class ApiResult:
    ok: bool
    data: Any = None
    status: int | None = None
    reason: str | None = None
    detail: str | None = None
    warnings: tuple[dict[str, Any], ...] = ()


def sanitize_detail(text: str | None, max_len: int = 160) -> str | None:
    if not text:
        return None
    cleaned = " ".join(str(text).split())
    cleaned = TOKEN_LEAK_RE.sub("<redacted-token>", cleaned)
    cleaned = PATH_LEAK_RE.sub("<redacted-path>", cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    return cleaned or None


def classify_api_error(status: int | None, message: str | None) -> tuple[str, str | None]:
    detail = sanitize_detail(message)
    low = (detail or "").lower()
    if "branch not protected" in low:
        return "branch_not_protected", detail
    if status == 404 or "not found" in low:
        return "not_found", detail
    if status == 403 or "http 403" in low:
        if "upgrade to github pro" in low or "make this repository public" in low:
            return "plan_restricted", detail
        if "github app" in low or "installation" in low:
            return "requires_github_app_auth", detail
        return "forbidden", detail
    if status == 401 or "http 401" in low:
        return "unauthorized", detail
    return "api_error", detail


def _extract_http_status_and_message(stdout: str, stderr: str) -> tuple[int | None, str]:
    status: int | None = None
    message = ""
    for raw in (stderr, stdout):
        text = (raw or "").strip()
        if not text:
            continue
        if text.startswith("{"):
            try:
                payload = json.loads(text)
            except json.JSONDecodeError:
                payload = None
            if isinstance(payload, dict) and isinstance(payload.get("message"), str) and payload["message"]:
                raw_status = payload.get("status")
                if raw_status is not None:
                    try:
                        status = int(str(raw_status))
                    except ValueError:
                        pass
                message = payload["message"]
                break
    if status is None:
        for raw in (stderr, stdout):
            m = re.search(r"HTTP\s+(\d{3})", raw or "")
            if m:
                status = int(m.group(1))
                break
    if not message:
        err_text = (stderr or "").strip()
        if err_text:
            message = err_text.splitlines()[0]
    return status, message


def _validate_api_path(path: str) -> str:
    if not isinstance(path, str) or not SAFE_API_PATH_RE.fullmatch(path) or ".." in path.split("/"):
        raise ValueError("Unsafe GitHub API endpoint path")
    return path


def _make_warning(field: str, reason: str, detail: str | None = None) -> dict[str, Any]:
    entry: dict[str, Any] = {"field": field, "reason": reason}
    if detail:
        entry["detail"] = sanitize_detail(detail)
    return entry


class GhApiClient:
    """Strictly read-only GitHub REST API client backed by ``gh api``."""

    def __init__(self) -> None:
        self._authenticated_login: str | None = None
        self._authenticated_login_error: ApiResult | None = None

    def _exec_gh_get(self, path: str, *, paginate: bool = False) -> ApiResult:
        try:
            safe_path = _validate_api_path(path)
        except ValueError as exc:
            return ApiResult(ok=False, reason="api_error", detail=sanitize_detail(str(exc)))
        if paginate:
            cmd = ["gh", "api", "--method", "GET", "--paginate", "--slurp", "--", safe_path]
        else:
            cmd = ["gh", "api", "--method", "GET", "--", safe_path]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            return ApiResult(ok=False, reason="api_error", detail="gh api request timed out")
        except OSError as exc:
            return ApiResult(ok=False, reason="api_error", detail=sanitize_detail(str(exc)))
        if proc.returncode != 0:
            status, message = _extract_http_status_and_message(proc.stdout, proc.stderr)
            reason, detail = classify_api_error(status, message)
            return ApiResult(ok=False, status=status, reason=reason, detail=detail)
        body = proc.stdout.strip()
        if not body:
            return ApiResult(ok=True, data=None, status=200)
        try:
            return ApiResult(ok=True, data=json.loads(body), status=200)
        except json.JSONDecodeError as exc:
            return ApiResult(ok=False, status=200, reason="parse_error", detail=sanitize_detail(str(exc)))

    def _get(self, path: str) -> ApiResult:
        return self._exec_gh_get(path, paginate=False)

    def _get_paginated(self, path: str) -> ApiResult:
        res = self._exec_gh_get(path, paginate=True)
        if not res.ok:
            return res
        pages = res.data if isinstance(res.data, list) else []
        items: list[Any] = []
        for page in pages:
            if isinstance(page, list):
                items.extend(page)
            elif isinstance(page, dict):
                items.append(page)
        return ApiResult(ok=True, data=items, status=res.status)

    def _get_authenticated_login(self) -> tuple[str | None, ApiResult | None]:
        if self._authenticated_login is not None or self._authenticated_login_error is not None:
            return self._authenticated_login, self._authenticated_login_error
        res = self._get("user")
        if res.ok and isinstance(res.data, dict) and isinstance(res.data.get("login"), str):
            self._authenticated_login = res.data["login"]
        else:
            self._authenticated_login_error = res
        return self._authenticated_login, self._authenticated_login_error

    def list_owner_repos(self, owner: str) -> ApiResult:
        if not OWNER_RE.fullmatch(owner):
            return ApiResult(ok=False, reason="api_error", detail="invalid owner name")
        warnings: list[dict[str, Any]] = []
        login, auth_err = self._get_authenticated_login()
        if login and login.lower() == owner.lower():
            auth_res = self._get_paginated("user/repos?affiliation=owner&per_page=100")
            if auth_res.ok and isinstance(auth_res.data, list):
                filtered = [
                    r
                    for r in auth_res.data
                    if isinstance(r, dict)
                    and str((r.get("owner") or {}).get("login") or "").lower() == owner.lower()
                ]
                return ApiResult(ok=True, data=filtered, status=auth_res.status)
            # Authenticated owner enumeration failed; preserve a discovery warning if public fallback succeeds.
            warnings.append(
                _make_warning(
                    "owner_repos.private_enumeration",
                    auth_res.reason or "api_error",
                    auth_res.detail or "Authenticated /user/repos lookup failed; private repositories may be missing.",
                )
            )
            pub_res = self._get_paginated(f"users/{quote(owner, safe='')}/repos?type=owner&per_page=100")
            if pub_res.ok:
                return ApiResult(ok=True, data=pub_res.data, status=pub_res.status, warnings=tuple(warnings))
            return auth_res

        if auth_err is not None:
            warnings.append(
                _make_warning(
                    "owner_repos.authenticated_user",
                    auth_err.reason or "api_error",
                    auth_err.detail or "Could not verify authenticated login; private repositories may be missing.",
                )
            )

        org_res = self._get_paginated(f"orgs/{quote(owner, safe='')}/repos?per_page=100")
        if org_res.ok:
            return ApiResult(ok=True, data=org_res.data, status=org_res.status, warnings=tuple(warnings))
        if org_res.reason != "not_found":
            warnings.append(
                _make_warning(
                    "owner_repos.org_enumeration",
                    org_res.reason or "api_error",
                    org_res.detail or "Organization repository enumeration failed; private repositories may be missing.",
                )
            )

        user_res = self._get_paginated(f"users/{quote(owner, safe='')}/repos?type=owner&per_page=100")
        if user_res.ok:
            if not warnings and login and login.lower() != owner.lower():
                warnings.append(
                    _make_warning(
                        "owner_repos.private_enumeration",
                        "forbidden",
                        "Public user endpoint used for non-self owner; private repositories are not enumerated.",
                    )
                )
            return ApiResult(ok=True, data=user_res.data, status=user_res.status, warnings=tuple(warnings))
        return ApiResult(
            ok=False,
            status=user_res.status,
            reason=user_res.reason,
            detail=user_res.detail,
            warnings=tuple(warnings),
        )

    def get_repo(self, slug: str) -> ApiResult:
        return self._get(f"repos/{slug}")

    def get_branch_head_sha(self, slug: str, branch: str) -> ApiResult:
        res = self._get(f"repos/{slug}/branches/{quote(branch, safe='')}")
        if not res.ok:
            return res
        sha = ((res.data or {}).get("commit") or {}).get("sha") if isinstance(res.data, dict) else None
        if isinstance(sha, str) and SHA_RE.fullmatch(sha):
            return ApiResult(ok=True, data=sha, status=200)
        return ApiResult(ok=False, reason="parse_error", detail="missing commit sha on default branch")

    def get_branch_rules(self, slug: str, branch: str) -> ApiResult:
        return self._get_paginated(f"repos/{slug}/rules/branches/{quote(branch, safe='')}?per_page=100")

    def list_rulesets(self, slug: str) -> ApiResult:
        return self._get_paginated(f"repos/{slug}/rulesets?per_page=100")

    def get_ruleset(self, slug: str, ruleset_id: int) -> ApiResult:
        return self._get(f"repos/{slug}/rulesets/{ruleset_id}")

    def get_branch_protection(self, slug: str, branch: str) -> ApiResult:
        return self._get(f"repos/{slug}/branches/{quote(branch, safe='')}/protection")

    def get_actions_permissions(self, slug: str) -> ApiResult:
        return self._get(f"repos/{slug}/actions/permissions")

    def get_actions_workflow_permissions(self, slug: str) -> ApiResult:
        return self._get(f"repos/{slug}/actions/permissions/workflow")

    def list_actions_workflows(self, slug: str) -> ApiResult:
        res = self._get_paginated(f"repos/{slug}/actions/workflows?per_page=100")
        if not res.ok:
            return res
        merged: list[dict[str, Any]] = []
        for entry in res.data or []:
            if isinstance(entry, dict) and isinstance(entry.get("workflows"), list):
                merged.extend(w for w in entry["workflows"] if isinstance(w, dict))
            elif isinstance(entry, dict) and "path" in entry:
                merged.append(entry)
        return ApiResult(ok=True, data=merged, status=200)

    def list_actions_variables(self, slug: str) -> ApiResult:
        res = self._get_paginated(f"repos/{slug}/actions/variables?per_page=100")
        if not res.ok:
            return res
        merged: list[dict[str, Any]] = []
        for entry in res.data or []:
            if isinstance(entry, dict) and isinstance(entry.get("variables"), list):
                merged.extend(v for v in entry["variables"] if isinstance(v, dict))
            elif isinstance(entry, dict) and "name" in entry:
                merged.append(entry)
        return ApiResult(ok=True, data=merged, status=200)

    def list_actions_secret_names(self, slug: str, *, environment: str | None = None) -> ApiResult:
        base = f"repos/{slug}/environments/{quote(environment, safe='')}" if environment else f"repos/{slug}/actions"
        res = self._get_paginated(f"{base}/secrets?per_page=100")
        if not res.ok:
            return res
        names: list[str] = []
        for entry in res.data or []:
            if isinstance(entry, dict) and isinstance(entry.get("secrets"), list):
                for item in entry["secrets"]:
                    if isinstance(item, dict) and isinstance(item.get("name"), str):
                        names.append(item["name"])
            elif isinstance(entry, dict) and isinstance(entry.get("name"), str):
                names.append(entry["name"])
        return ApiResult(ok=True, data=sorted(set(names)), status=200)

    def list_directory(self, slug: str, path: str, ref: str) -> ApiResult:
        encoded = "/".join(quote(part, safe="") for part in path.strip("/").split("/") if part)
        suffix = f"/{encoded}" if encoded else ""
        return self._get(f"repos/{slug}/contents{suffix}?ref={quote(ref, safe='')}")

    def get_file_text(self, slug: str, path: str, ref: str) -> ApiResult:
        encoded = "/".join(quote(part, safe="") for part in path.strip("/").split("/") if part)
        res = self._get(f"repos/{slug}/contents/{encoded}?ref={quote(ref, safe='')}")
        if not res.ok:
            return res
        if not isinstance(res.data, dict):
            return ApiResult(ok=False, reason="parse_error", detail="expected file object")
        size = res.data.get("size")
        if isinstance(size, int) and size > MAX_WORKFLOW_BYTES:
            return ApiResult(ok=False, reason="file_too_large", detail=f"size {size} exceeds limit")
        raw = res.data.get("content")
        encoding = res.data.get("encoding")
        if not isinstance(raw, str) or encoding != "base64":
            return ApiResult(ok=False, reason="parse_error", detail="unexpected file encoding")
        try:
            decoded = base64.b64decode(raw).decode("utf-8")
        except (ValueError, UnicodeDecodeError) as exc:
            return ApiResult(ok=False, reason="parse_error", detail=sanitize_detail(str(exc)))
        return ApiResult(ok=True, data=decoded, status=200)


class SnapshotClient:
    """Offline client backed by an in-memory or JSON fixture dictionary."""

    def __init__(self, snapshot: dict[str, Any]) -> None:
        self._snapshot = snapshot

    @staticmethod
    def _to_result(entry: Any, default_not_found: bool = True) -> ApiResult:
        if entry is None:
            if default_not_found:
                return ApiResult(ok=False, status=404, reason="not_found", detail="Not Found")
            return ApiResult(ok=True, data=None, status=200)
        if isinstance(entry, dict) and "__error__" in entry:
            err = entry["__error__"]
            status = err.get("status")
            reason = err.get("reason")
            detail = sanitize_detail(err.get("detail") or err.get("message"))
            if not reason:
                reason, detail = classify_api_error(status, detail)
            return ApiResult(ok=False, status=status, reason=reason, detail=detail)
        return ApiResult(ok=True, data=entry, status=200)

    def _repo_entry(self, slug: str) -> dict[str, Any]:
        repos = self._snapshot.get("repos") or {}
        if slug in repos:
            return repos[slug]
        low = slug.lower()
        for key, value in repos.items():
            if key.lower() == low:
                return value
        return {}

    def list_owner_repos(self, owner: str) -> ApiResult:
        if "owner_repos" in self._snapshot:
            return self._to_result(self._snapshot["owner_repos"])
        items = []
        for entry in (self._snapshot.get("repos") or {}).values():
            meta = entry.get("meta")
            if isinstance(meta, dict):
                items.append(meta)
        return ApiResult(ok=True, data=items, status=200)

    def get_repo(self, slug: str) -> ApiResult:
        entry = self._repo_entry(slug)
        return self._to_result(entry.get("meta"))

    def get_branch_head_sha(self, slug: str, branch: str) -> ApiResult:
        entry = self._repo_entry(slug)
        return self._to_result(entry.get("head_sha"))

    def get_branch_rules(self, slug: str, branch: str) -> ApiResult:
        entry = self._repo_entry(slug)
        return self._to_result(entry.get("branch_rules"))

    def list_rulesets(self, slug: str) -> ApiResult:
        entry = self._repo_entry(slug)
        return self._to_result(entry.get("rulesets"))

    def get_ruleset(self, slug: str, ruleset_id: int) -> ApiResult:
        entry = self._repo_entry(slug)
        details = entry.get("ruleset_details") or {}
        key = str(ruleset_id)
        if ruleset_id in details:
            return self._to_result(details[ruleset_id])
        if key in details:
            return self._to_result(details[key])
        return ApiResult(ok=False, status=404, reason="not_found", detail="Not Found")

    def get_branch_protection(self, slug: str, branch: str) -> ApiResult:
        entry = self._repo_entry(slug)
        return self._to_result(entry.get("branch_protection"))

    def get_actions_permissions(self, slug: str) -> ApiResult:
        entry = self._repo_entry(slug)
        return self._to_result(entry.get("actions_permissions"))

    def get_actions_workflow_permissions(self, slug: str) -> ApiResult:
        entry = self._repo_entry(slug)
        return self._to_result(entry.get("actions_workflow_permissions"))

    def list_actions_workflows(self, slug: str) -> ApiResult:
        entry = self._repo_entry(slug)
        if "actions_workflows" in entry:
            return self._to_result(entry["actions_workflows"])
        return ApiResult(ok=False, status=404, reason="not_found", detail="Not Found")

    def list_actions_variables(self, slug: str) -> ApiResult:
        entry = self._repo_entry(slug)
        return self._to_result(entry.get("actions_variables"))

    def list_actions_secret_names(self, slug: str, *, environment: str | None = None) -> ApiResult:
        entry = self._repo_entry(slug)
        if environment is not None:
            return self._to_result((entry.get("environment_secret_names") or {}).get(environment))
        return self._to_result(entry.get("actions_secret_names"))

    def list_directory(self, slug: str, path: str, ref: str) -> ApiResult:
        entry = self._repo_entry(slug)
        dirs = entry.get("directories") or {}
        norm = path.strip("/")
        if norm in dirs:
            return self._to_result(dirs[norm])
        files = entry.get("files") or {}
        if isinstance(files, dict):
            prefix = f"{norm}/" if norm else ""
            seen: dict[str, dict[str, str]] = {}
            for fpath in files:
                clean = fpath.strip("/")
                if prefix and not clean.startswith(prefix):
                    continue
                rest = clean[len(prefix) :] if prefix else clean
                if not rest:
                    continue
                head, sep, _ = rest.partition("/")
                seen.setdefault(
                    head,
                    {
                        "name": head,
                        "path": f"{prefix}{head}",
                        "type": "dir" if sep else "file",
                    },
                )
            if seen:
                return ApiResult(ok=True, data=sorted(seen.values(), key=lambda x: x["name"]), status=200)
        return ApiResult(ok=False, status=404, reason="not_found", detail="Not Found")

    def get_file_text(self, slug: str, path: str, ref: str) -> ApiResult:
        entry = self._repo_entry(slug)
        files = entry.get("files") or {}
        norm = path.strip("/")
        if norm in files:
            return self._to_result(files[norm])
        return ApiResult(ok=False, status=404, reason="not_found", detail="Not Found")


def _parse_repo_list(raw: str | None, owner: str) -> list[str]:
    if not raw:
        return []
    owner_low = owner.lower()
    out: list[str] = []
    seen: set[str] = set()
    for part in re.split(r"[,\n]", raw):
        token = part.strip()
        if not token:
            continue
        slug = token.lower() if "/" in token else f"{owner_low}/{token.lower()}"
        if slug not in seen:
            seen.add(slug)
            out.append(slug)
    return sorted(out)


def _resolve_workflow_input(
    with_map: dict[str, Any],
    key: str,
    default: Any,
    expected_type: str,
) -> dict[str, Any]:
    if key not in with_map or with_map[key] is None:
        return {"value": default, "source": "default"}
    raw = with_map[key]
    if isinstance(raw, str) and EXPR_RE.search(raw):
        return {
            "value": "unknown",
            "source": "expression",
            "reason": "dynamic_expression",
            "expression": sanitize_detail(raw, max_len=120),
        }
    if expected_type == "bool":
        if isinstance(raw, bool):
            return {"value": raw, "source": "explicit"}
        if isinstance(raw, str) and raw.strip().lower() in ("true", "false"):
            return {"value": raw.strip().lower() == "true", "source": "explicit"}
        return {"value": "unknown", "source": "explicit", "reason": "unrecognized_type"}
    if expected_type == "int":
        if isinstance(raw, int) and not isinstance(raw, bool):
            return {"value": raw, "source": "explicit"}
        if isinstance(raw, str):
            try:
                return {"value": int(raw.strip()), "source": "explicit"}
            except ValueError:
                pass
        return {"value": "unknown", "source": "explicit", "reason": "unrecognized_type"}
    return {"value": str(raw), "source": "explicit"}


def _normalize_caller_with(with_map: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(with_map, dict):
        return {}
    normalized: dict[str, dict[str, Any]] = {}
    for raw_key in sorted(str(k) for k in with_map if isinstance(k, str) and k):
        raw = with_map[raw_key]
        if isinstance(raw, str) and EXPR_RE.search(raw):
            normalized[raw_key] = {
                "kind": "expression",
                "expression": sanitize_detail(raw, max_len=240) or "",
            }
        elif raw is None or isinstance(raw, bool):
            normalized[raw_key] = {"kind": "literal", "value": raw}
        elif isinstance(raw, int):
            normalized[raw_key] = {"kind": "literal", "value": raw}
        elif isinstance(raw, float):
            if math.isfinite(raw):
                normalized[raw_key] = {"kind": "literal", "value": raw}
            else:
                normalized[raw_key] = {"kind": "complex"}
        elif isinstance(raw, str):
            has_control = any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)
            if (
                len(raw) <= 512
                and not has_control
                and not TOKEN_LEAK_RE.search(raw)
                and not PATH_LEAK_RE.search(raw)
            ):
                normalized[raw_key] = {"kind": "literal", "value": raw}
            else:
                normalized[raw_key] = {"kind": "redacted_literal"}
        elif isinstance(raw, (list, dict)):
            normalized[raw_key] = {"kind": "complex"}
        else:
            normalized[raw_key] = {"kind": "redacted_literal"}
    return normalized


def _normalize_caller_secrets(raw_secrets: Any) -> dict[str, Any]:
    if isinstance(raw_secrets, str) and raw_secrets.strip().lower() == "inherit":
        return {"mode": "inherit"}
    if isinstance(raw_secrets, dict):
        names = sorted(str(k) for k in raw_secrets if isinstance(k, str) and k)
        return {"mode": "explicit" if names else "none", "names": names}
    if raw_secrets is None:
        return {"mode": "none", "names": []}
    return {"mode": "unknown"}


def _normalize_caller_permissions(doc: dict[str, Any], job: dict[str, Any]) -> dict[str, Any]:
    if "permissions" in job:
        raw = job.get("permissions")
    elif "permissions" in doc:
        raw = doc.get("permissions")
    else:
        return {"mode": "default"}

    if raw is None:
        return {"mode": "unknown"}
    if isinstance(raw, str):
        token = raw.strip().lower()
        if token in ("read-all", "write-all"):
            return {"mode": token}
        return {"mode": "unknown"}
    if isinstance(raw, dict):
        scopes: dict[str, str] = {}
        for k, v in sorted(raw.items(), key=lambda item: str(item[0])):
            if isinstance(k, str) and k and isinstance(v, str) and v.strip():
                scopes[k.strip().lower()] = v.strip().lower()
        return {"mode": "explicit", "scopes": scopes}
    return {"mode": "unknown"}


def _normalize_caller_triggers(doc: dict[str, Any]) -> dict[str, list[str]]:
    raw_on = doc["on"] if "on" in doc else doc.get(True)
    triggers: dict[str, list[str]] = {}
    if isinstance(raw_on, str) and raw_on.strip():
        triggers[raw_on.strip()] = []
    elif isinstance(raw_on, list):
        for item in raw_on:
            if isinstance(item, str) and item.strip():
                triggers[item.strip()] = []
    elif isinstance(raw_on, dict):
        for ev, cfg in sorted(raw_on.items(), key=lambda item: str(item[0])):
            if not isinstance(ev, str) or not ev.strip():
                continue
            types: list[str] = []
            if isinstance(cfg, dict):
                raw_types = cfg.get("types")
                if isinstance(raw_types, str) and raw_types.strip():
                    types = [raw_types.strip()]
                elif isinstance(raw_types, list):
                    types = sorted({str(t).strip() for t in raw_types if isinstance(t, str) and t.strip()})
            triggers[ev.strip()] = types
    return dict(sorted(triggers.items()))


MAX_OUTPUT_WALK_DEPTH = 32
MAX_OUTPUT_WALK_NODES = 10_000
_IDENT_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")


def _skip_ws(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos] in " \t\r\n":
        pos += 1
    return pos


def _read_ident(text: str, pos: int) -> tuple[str | None, int]:
    n = len(text)
    start = pos
    while pos < n and text[pos] in _IDENT_CHARS:
        pos += 1
    return (text[start:pos], pos) if pos > start else (None, start)


def _read_member_access(text: str, pos: int) -> tuple[str, str | None, int]:
    """Parse one member access (.ident, .*, ['literal'], or dynamic [...]).

    Returns (kind, name, next_pos) where kind is 'static', 'wildcard', 'dynamic', or 'none'.
    """
    pos = _skip_ws(text, pos)
    n = len(text)
    if pos >= n:
        return "none", None, pos
    ch = text[pos]
    if ch == ".":
        pos = _skip_ws(text, pos + 1)
        if pos < n and text[pos] == "*":
            return "wildcard", None, pos + 1
        ident, next_pos = _read_ident(text, pos)
        if ident is not None:
            return "static", ident, next_pos
        return "dynamic", None, pos
    if ch == "[":
        inner = _skip_ws(text, pos + 1)
        if inner < n and text[inner] == "'":
            end_q = inner + 1
            has_escaped = False
            while end_q < n:
                if text[end_q] == "'":
                    if end_q + 1 < n and text[end_q + 1] == "'":
                        has_escaped = True
                        end_q += 2
                        continue
                    break
                end_q += 1
            if end_q < n:
                after_q = _skip_ws(text, end_q + 1)
                if after_q < n and text[after_q] == "]":
                    if has_escaped:
                        return "dynamic", None, after_q + 1
                    literal = text[inner + 1 : end_q]
                    return "static", literal, after_q + 1
        return "dynamic", None, pos + 1
    return "none", None, pos


def _scan_output_refs_in_expr(expr: str, root_name: str, target_job_id: str, found: set[str]) -> bool:
    """Linear O(N) scan of one GitHub Actions expression for root_name.<job>.outputs.<key>."""
    low = expr.lower()
    root_low = root_name.lower()
    target_low = target_job_id.lower()
    rlen = len(root_low)
    n = len(expr)
    idx = 0

    while idx < n:
        ch = expr[idx]
        if ch == "'":
            idx += 1
            while idx < n:
                if expr[idx] == "'":
                    idx += 1
                    if idx < n and expr[idx] == "'":
                        idx += 1
                        continue
                    break
                idx += 1
            continue
        if (
            low.startswith(root_low, idx)
            and (idx == 0 or (expr[idx - 1] not in _IDENT_CHARS and expr[idx - 1] != "."))
            and (idx + rlen >= n or expr[idx + rlen] not in _IDENT_CHARS)
        ):
            idx += rlen
            k1, job_name, p1 = _read_member_access(expr, idx)
            if k1 in ("none", "wildcard", "dynamic"):
                return True
            assert job_name is not None
            if job_name.lower() != target_low:
                idx = p1
                continue

            k2, prop_name, p2 = _read_member_access(expr, p1)
            if k2 in ("none", "wildcard", "dynamic"):
                return True
            assert prop_name is not None
            prop_low = prop_name.lower()
            if prop_low != "outputs":
                idx = p2
                continue

            k3, out_name, p3 = _read_member_access(expr, p2)
            if k3 != "static" or not out_name or not all(c in _IDENT_CHARS for c in out_name):
                return True
            found.add(out_name)
            idx = p3
            continue
        idx += 1

    return False


def _extract_github_expressions(text: str) -> tuple[list[str], bool]:
    """Quote-aware linear O(N) extraction of ${{ ... }} spans. Returns (exprs, unterminated)."""
    exprs: list[str] = []
    n = len(text)
    idx = 0
    while idx < n:
        start = text.find("${{", idx)
        if start < 0:
            break
        pos = start + 3
        in_quote = False
        closed = False
        while pos < n:
            ch = text[pos]
            if in_quote:
                if ch == "'":
                    if pos + 1 < n and text[pos + 1] == "'":
                        pos += 2
                        continue
                    in_quote = False
                pos += 1
            else:
                if ch == "'":
                    in_quote = True
                    pos += 1
                elif ch == "}" and pos + 1 < n and text[pos + 1] == "}":
                    exprs.append(text[start + 3 : pos])
                    idx = pos + 2
                    closed = True
                    break
                else:
                    pos += 1
        if not closed:
            exprs.append(text[start + 3 :])
            return exprs, True
    return exprs, False


def _scan_output_refs_in_string(
    text: str, root_name: str, target_job_id: str, found: set[str], *, implicit_expr: bool = False
) -> bool:
    """Scan GitHub Actions expressions in a YAML string value."""
    exprs, unterminated = _extract_github_expressions(text)
    if exprs:
        matched_dyn = any(_scan_output_refs_in_expr(e, root_name, target_job_id, found) for e in exprs)
        return matched_dyn or unterminated
    if implicit_expr:
        return _scan_output_refs_in_expr(text, root_name, target_job_id, found)
    return False


def _walk_strings_bounded(roots: list[Any], root_name: str, target_job_id: str, found: set[str]) -> tuple[bool, bool]:
    """Walk YAML nodes iteratively. Returns (dynamic_or_whole, truncated)."""
    seen_containers: set[int] = set()
    stack: list[tuple[Any, int, bool]] = [(r, 0, False) for r in roots]
    nodes_visited = 0
    dynamic_or_whole = False

    while stack:
        node, depth, implicit_expr = stack.pop()
        nodes_visited += 1
        if depth > MAX_OUTPUT_WALK_DEPTH or nodes_visited > MAX_OUTPUT_WALK_NODES:
            return False, True
        if isinstance(node, str):
            if _scan_output_refs_in_string(node, root_name, target_job_id, found, implicit_expr=implicit_expr):
                dynamic_or_whole = True
        elif isinstance(node, list):
            nid = id(node)
            if nid in seen_containers:
                continue
            seen_containers.add(nid)
            for item in node:
                stack.append((item, depth + 1, False))
        elif isinstance(node, dict):
            nid = id(node)
            if nid in seen_containers:
                continue
            seen_containers.add(nid)
            for k, val in node.items():
                stack.append((val, depth + 1, isinstance(k, str) and k == "if"))

    return dynamic_or_whole, False


def _collect_referenced_outputs(
    doc: dict[str, Any], jobs: dict[str, Any], target_job_id: str
) -> tuple[list[str] | None, bool]:
    found: set[str] = set()
    other_jobs = [other_job for other_id, other_job in jobs.items() if str(other_id) != target_job_id]
    dyn_jobs, trunc_jobs = _walk_strings_bounded(other_jobs, "needs", target_job_id, found)
    if trunc_jobs:
        return None, True

    raw_on = doc["on"] if "on" in doc else doc.get(True)
    wc_outputs = (
        raw_on.get("workflow_call", {}).get("outputs")
        if isinstance(raw_on, dict) and isinstance(raw_on.get("workflow_call"), dict)
        else None
    )
    dyn_wc = False
    if wc_outputs is not None:
        dyn_wc, trunc_wc = _walk_strings_bounded([wc_outputs], "jobs", target_job_id, found)
        if trunc_wc:
            return None, True

    if dyn_jobs or dyn_wc:
        return None, False
    return sorted(found), False


def _extract_caller_interface(
    doc: dict[str, Any],
    jobs: dict[str, Any],
    job_id: str,
    job: dict[str, Any],
    triggers: dict[str, list[str]],
) -> tuple[dict[str, Any], bool]:
    ref_outputs, truncated = _collect_referenced_outputs(doc, jobs, job_id)
    iface: dict[str, Any] = {
        "with": _normalize_caller_with(job.get("with")),
        "secrets": _normalize_caller_secrets(job.get("secrets")),
        "permissions": _normalize_caller_permissions(doc, job),
        "triggers": dict(triggers),
    }
    if ref_outputs is not None:
        iface["referenced_outputs"] = ref_outputs
    return iface, truncated


def _is_job_statically_disabled(job: dict[str, Any]) -> bool:
    cond = job.get("if")
    if cond is False:
        return True
    if isinstance(cond, str) and JOB_IF_FALSE_RE.fullmatch(cond):
        return True
    return False


def _parse_reusable_uses(uses: str, owner: str, repo_slug: str) -> dict[str, Any] | None:
    if not isinstance(uses, str):
        return None
    stripped = uses.strip()
    owner_dot_github = f"{owner}/.github"
    if repo_slug.lower() == owner_dot_github.lower() and stripped.startswith("./.github/workflows/"):
        workflow_name = stripped.split("/")[-1]
        return {
            "uses": stripped,
            "target_repo": owner_dot_github,
            "target_workflow": workflow_name,
            "ref_kind": "local",
            "ref": None,
        }
    prefix = f"{owner_dot_github}/.github/workflows/"
    if stripped.lower().startswith(prefix.lower()) and "@" in stripped:
        path_part, _, ref = stripped.partition("@")
        workflow_name = path_part.split("/")[-1]
        ref = ref.strip()
        ref_kind = "sha" if SHA_RE.fullmatch(ref) else "tag_or_branch"
        return {
            "uses": stripped,
            "target_repo": owner_dot_github,
            "target_workflow": workflow_name,
            "ref_kind": ref_kind,
            "ref": ref,
        }
    return None


def _classify_pin(ref_kind: str, ref: str | None, source_head_sha: str | None) -> str:
    if ref_kind == "local":
        return "local"
    if ref_kind != "sha" or not ref:
        return "unpinned"
    if not source_head_sha:
        return "unknown"
    return "current" if ref == source_head_sha else "stale"


def _add_unknown(
    unknowns: list[dict[str, Any]],
    field: str,
    reason: str,
    detail: str | None = None,
) -> None:
    unknowns.append(_make_warning(field, reason, detail))


def _parse_benchmark_pct(raw: str | None) -> int:
    if not raw:
        return 0
    try:
        val = float(raw)
    except ValueError:
        return 0
    if not math.isfinite(val):
        return 0
    floored = math.floor(val)
    if floored < 1:
        return 0
    return min(100, int(floored))


def _central_app_key_status(client: Any, slug: str, ref: str, unknowns: list[dict[str, Any]]) -> bool | str:
    field = "central_review.has_private_key_secret"
    workflow = client.get_file_text(slug, ".github/workflows/central-pr-review.yml", ref)
    if not workflow.ok:
        _add_unknown(unknowns, field, workflow.reason or "api_error", workflow.detail)
        return "unknown"
    try:
        jobs = yaml.safe_load(workflow.data)["jobs"]
        environment = jobs.get("discover", {}).get("environment")
        if isinstance(environment, dict):
            environment = environment.get("name", "unknown")
    except (yaml.YAMLError, KeyError, TypeError, AttributeError):
        _add_unknown(unknowns, field, "parse_error", "Central discovery workflow could not be parsed.")
        return "unknown"
    if environment not in (None, "central-review"):
        _add_unknown(unknowns, field, "dynamic_value", "Central discovery credential scope is unverified.")
        return "unknown"

    secrets = client.list_actions_secret_names(slug, environment=environment)
    if secrets.ok and isinstance(secrets.data, list):
        if "CENTRAL_REVIEW_APP_PRIVATE_KEY" in secrets.data:
            return True
        if environment is not None:
            # Jobs can still inherit a repository secret when the environment does not override it.
            secrets = client.list_actions_secret_names(slug)
            if secrets.ok and isinstance(secrets.data, list):
                return "CENTRAL_REVIEW_APP_PRIVATE_KEY" in secrets.data
        else:
            return False
    _add_unknown(unknowns, field, secrets.reason or "api_error", secrets.detail)
    return "unknown"


def collect_central_review_config(
    client: Any,
    owner: str,
) -> tuple[dict[str, Any], str | None]:
    """Read central reviewer configuration and HEAD SHA from <owner>/.github."""
    source_slug = f"{owner}/.github"
    unknowns: list[dict[str, Any]] = []

    repo_res = client.get_repo(source_slug)
    default_branch = "main"
    if repo_res.ok and isinstance(repo_res.data, dict):
        default_branch = str(repo_res.data.get("default_branch") or "main")
    else:
        _add_unknown(unknowns, "source_repo", repo_res.reason or "api_error", repo_res.detail)

    head_sha: str | None = None
    sha_res = client.get_branch_head_sha(source_slug, default_branch)
    if sha_res.ok and isinstance(sha_res.data, str) and SHA_RE.fullmatch(sha_res.data):
        head_sha = sha_res.data
    else:
        _add_unknown(unknowns, "source_repo.head_sha", sha_res.reason or "api_error", sha_res.detail)

    vars_res = client.list_actions_variables(source_slug)
    vars_map: dict[str, str] = {}
    vars_status = "known"
    if vars_res.ok and isinstance(vars_res.data, list):
        for item in vars_res.data:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                name = item["name"]
                if name in CENTRAL_VAR_NAMES:
                    vars_map[name] = str(item.get("value") or "")
    else:
        vars_status = "unknown"
        _add_unknown(unknowns, "central_review.variables", vars_res.reason or "api_error", vars_res.detail)

    has_private_key = _central_app_key_status(client, source_slug, head_sha or default_branch, unknowns)

    if vars_status == "known":
        enabled_flag: Any = vars_map.get("CENTRAL_REVIEW_ENABLED", "").strip().lower() != "false"
        has_client_id: Any = bool(vars_map.get("CENTRAL_REVIEW_APP_CLIENT_ID", "").strip())
        if not enabled_flag or not has_client_id:
            workflow_ready: Any = False
        elif has_private_key is True:
            workflow_ready = True
        elif has_private_key is False:
            workflow_ready = False
        else:
            workflow_ready = "unknown"
        allow_repos: Any = _parse_repo_list(vars_map.get("CENTRAL_REVIEW_REPOS"), owner)
        exclude_repos: Any = _parse_repo_list(vars_map.get("CENTRAL_REVIEW_EXCLUDE_REPOS"), owner)
        allow_private: Any = vars_map.get("CENTRAL_REVIEW_ALLOW_PRIVATE") == "true"
        enable_gate_dispatch: Any = vars_map.get("CENTRAL_REVIEW_ENABLE_GATE") == "true"
        benchmark_pct: Any = _parse_benchmark_pct(vars_map.get("CENTRAL_REVIEW_BENCHMARK_PCT"))
        routine_models: Any = (
            vars_map.get("PR_REVIEW_ROUTINE_MODELS") or vars_map.get("PR_REVIEW_MODELS") or None
        )
        high_models: Any = (
            vars_map.get("PR_REVIEW_HIGH_MODELS") or vars_map.get("PR_REVIEW_MODELS") or None
        )
    else:
        enabled_flag = "unknown"
        has_client_id = "unknown"
        workflow_ready = "unknown"
        allow_repos = "unknown"
        exclude_repos = "unknown"
        allow_private = "unknown"
        enable_gate_dispatch = "unknown"
        benchmark_pct = "unknown"
        routine_models = "unknown"
        high_models = "unknown"

    _add_unknown(
        unknowns,
        "central_review.app_installations",
        "requires_github_app_auth",
        "User tokens cannot list GitHub App repository installations.",
    )

    config: dict[str, Any] = {
        "source_repo": source_slug,
        "default_branch": default_branch,
        "head_sha": head_sha or "unknown",
        "variables_status": vars_status,
        "enabled_flag": enabled_flag,
        "has_app_client_id": has_client_id,
        "has_private_key_secret": has_private_key,
        "workflow_ready": workflow_ready,
        "allow_repos": allow_repos,
        "exclude_repos": exclude_repos,
        "allow_private_repos": allow_private,
        "enable_gate_dispatch": enable_gate_dispatch,
        "benchmark_pct": benchmark_pct,
        "routine_models": routine_models,
        "high_models": high_models,
        "app_installations": {
            "status": "unknown",
            "reason": "requires_github_app_auth",
        },
        "unknowns": unknowns,
    }
    return config, head_sha


def _inspect_workflows(
    client: Any,
    slug: str,
    default_branch: str,
    owner: str,
    source_head_sha: str | None,
    unknowns: list[dict[str, Any]],
) -> dict[str, Any]:
    dir_res = client.list_directory(slug, ".github/workflows", default_branch)
    workflow_files: list[str] = []
    files_status = "known"
    if dir_res.ok and isinstance(dir_res.data, list):
        workflow_files = sorted(
            item["name"]
            for item in dir_res.data
            if isinstance(item, dict)
            and item.get("type") == "file"
            and isinstance(item.get("name"), str)
            and item["name"].endswith((".yml", ".yaml"))
        )
    elif dir_res.reason == "not_found":
        workflow_files = []
    else:
        files_status = "unknown"
        _add_unknown(unknowns, "workflows.files", dir_res.reason or "api_error", dir_res.detail)

    reusable_callers: list[dict[str, Any]] = []
    intake_callers: list[dict[str, Any]] = []
    review_callers: list[dict[str, Any]] = []
    watcher_workflows: list[str] = []
    enabled_watcher_workflows: list[str] = []
    parse_errors: list[str] = []
    output_limit_files: set[str] = set()
    step_actions_total = 0
    step_actions_unpinned = 0

    for fname in workflow_files:
        fpath = f".github/workflows/{fname}"
        text_res = client.get_file_text(slug, fpath, default_branch)
        if not text_res.ok or not isinstance(text_res.data, str):
            parse_errors.append(fname)
            _add_unknown(
                unknowns,
                f"workflows.{fname}",
                text_res.reason or "api_error",
                text_res.detail,
            )
            continue
        try:
            doc = yaml.safe_load(text_res.data)
        except (yaml.YAMLError, ValueError, OverflowError) as exc:
            parse_errors.append(fname)
            _add_unknown(unknowns, f"workflows.{fname}", "parse_error", str(exc))
            continue
        if not isinstance(doc, dict):
            continue

        wf_name = str(doc.get("name") or "")
        is_watcher = fname == "copilot-review-watcher.yml" or "copilot review watcher" in wf_name.lower()
        if is_watcher:
            watcher_workflows.append(fname)

        jobs = doc.get("jobs")
        if not isinstance(jobs, dict):
            continue
        wf_triggers = _normalize_caller_triggers(doc)
        if is_watcher and any(
            isinstance(j, dict) and not _is_job_statically_disabled(j) for j in jobs.values()
        ):
            enabled_watcher_workflows.append(fname)
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                continue
            job_disabled = _is_job_statically_disabled(job)
            uses = job.get("uses")
            parsed_uses = _parse_reusable_uses(uses, owner, slug) if isinstance(uses, str) else None
            if parsed_uses:
                pin_status = _classify_pin(parsed_uses["ref_kind"], parsed_uses["ref"], source_head_sha)
                caller_iface, iface_truncated = _extract_caller_interface(
                    doc, jobs, str(job_id), job, wf_triggers
                )
                if iface_truncated and fname not in output_limit_files:
                    output_limit_files.add(fname)
                    _add_unknown(
                        unknowns,
                        f"workflows.{fname}.referenced_outputs",
                        "yaml_complexity_limit",
                        "Workflow YAML exceeded bounded output-reference traversal limit.",
                    )
                caller_entry = {
                    "caller_file": fpath,
                    "job": str(job_id),
                    "target_workflow": parsed_uses["target_workflow"],
                    "uses": parsed_uses["uses"],
                    "ref_kind": parsed_uses["ref_kind"],
                    "ref": parsed_uses["ref"],
                    "pin_status": pin_status,
                    "job_disabled": job_disabled,
                    "caller_interface": caller_iface,
                }
                reusable_callers.append(caller_entry)

                with_map = job.get("with") if isinstance(job.get("with"), dict) else {}
                if parsed_uses["target_workflow"] == "pr-intake.yml":
                    resolved = {
                        "enable_review_gate": _resolve_workflow_input(
                            with_map, "enable-review-gate", PR_INTAKE_DEFAULTS["enable-review-gate"], "bool"
                        ),
                        "provenance_only": _resolve_workflow_input(
                            with_map, "provenance-only", PR_INTAKE_DEFAULTS["provenance-only"], "bool"
                        ),
                        "enable_provenance_gate": _resolve_workflow_input(
                            with_map,
                            "enable-provenance-gate",
                            PR_INTAKE_DEFAULTS["enable-provenance-gate"],
                            "bool",
                        ),
                        "provenance_enforcement": _resolve_workflow_input(
                            with_map,
                            "provenance-enforcement",
                            PR_INTAKE_DEFAULTS["provenance-enforcement"],
                            "str",
                        ),
                        "provenance_scope": _resolve_workflow_input(
                            with_map, "provenance-scope", PR_INTAKE_DEFAULTS["provenance-scope"], "str"
                        ),
                        "review_bot_login": _resolve_workflow_input(
                            with_map, "review-bot-login", PR_INTAKE_DEFAULTS["review-bot-login"], "str"
                        ),
                    }
                    intake_callers.append(
                        {
                            "caller_file": fpath,
                            "job": str(job_id),
                            "pin_status": pin_status,
                            "ref": parsed_uses["ref"],
                            "job_disabled": job_disabled,
                            "inputs": resolved,
                        }
                    )
                elif parsed_uses["target_workflow"] == "pr-review.yml":
                    resolved = {
                        "rotate": _resolve_workflow_input(
                            with_map, "rotate", PR_REVIEW_DEFAULTS["rotate"], "bool"
                        ),
                        "enable_review_gate": _resolve_workflow_input(
                            with_map, "enable-review-gate", PR_REVIEW_DEFAULTS["enable-review-gate"], "bool"
                        ),
                        "convergence_cap": _resolve_workflow_input(
                            with_map, "convergence-cap", PR_REVIEW_DEFAULTS["convergence-cap"], "int"
                        ),
                        "target_repo": _resolve_workflow_input(with_map, "target-repo", "", "str"),
                    }
                    review_callers.append(
                        {
                            "caller_file": fpath,
                            "job": str(job_id),
                            "pin_status": pin_status,
                            "ref": parsed_uses["ref"],
                            "job_disabled": job_disabled,
                            "inputs": resolved,
                        }
                    )

            steps = job.get("steps")
            if isinstance(steps, list):
                for step in steps:
                    if not isinstance(step, dict):
                        continue
                    s_uses = step.get("uses")
                    if not isinstance(s_uses, str):
                        continue
                    s_uses = s_uses.strip()
                    if s_uses.startswith("./") or s_uses.startswith("docker://"):
                        continue
                    step_actions_total += 1
                    _, sep, s_ref = s_uses.partition("@")
                    if not sep or not SHA_RE.fullmatch(s_ref.strip()):
                        step_actions_unpinned += 1

    return {
        "files_status": files_status,
        "complete": files_status == "known" and not parse_errors,
        "workflow_files": workflow_files,
        "parse_errors": parse_errors,
        "reusable_callers": reusable_callers,
        "intake_callers": intake_callers,
        "review_callers": review_callers,
        "watcher_workflows": watcher_workflows,
        "enabled_watcher_workflows": enabled_watcher_workflows,
        "step_actions_total": step_actions_total,
        "step_actions_unpinned": step_actions_unpinned,
        "unknowns": list(unknowns),
    }


def _collect_workflow_states(
    client: Any,
    slug: str,
    unknowns: list[dict[str, Any]],
) -> tuple[str, dict[str, str]]:
    res = client.list_actions_workflows(slug)
    if not res.ok or not isinstance(res.data, list):
        _add_unknown(
            unknowns,
            "workflows.activation_states",
            res.reason or "api_error",
            res.detail,
        )
        return "unknown", {}
    states: dict[str, str] = {}
    for item in res.data:
        if isinstance(item, dict) and isinstance(item.get("path"), str) and isinstance(item.get("state"), str):
            states[item["path"].strip("/")] = item["state"]
    return "known", states


def _annotate_caller_activation(
    callers: list[dict[str, Any]],
    actions_enabled: Any,
    workflow_states_status: str,
    workflow_states: dict[str, str],
    unknowns: list[dict[str, Any]],
    *,
    record_unknowns: bool = True,
) -> None:
    for caller in callers:
        fpath = caller["caller_file"].strip("/")
        wf_state = workflow_states.get(fpath) if workflow_states_status == "known" else None
        caller["workflow_state"] = wf_state if wf_state is not None else "unknown"

        if actions_enabled is False:
            caller["executable"] = False
            caller["inactive_reason"] = "actions_disabled"
        elif caller.get("job_disabled") is True:
            caller["executable"] = False
            caller["inactive_reason"] = "job_if_false"
        elif wf_state is not None and wf_state != "active":
            caller["executable"] = False
            caller["inactive_reason"] = f"workflow_{wf_state}"
        elif actions_enabled == "unknown" or workflow_states_status != "known" or wf_state is None:
            caller["executable"] = "unknown"
            reason = (
                "actions_permissions_unknown"
                if actions_enabled == "unknown"
                else ("workflow_states_unknown" if workflow_states_status != "known" else "workflow_not_registered")
            )
            caller["inactive_reason"] = reason
            if record_unknowns:
                _add_unknown(
                    unknowns,
                    f"workflows.activation.{fpath}",
                    reason,
                    f"Could not confirm executable activation state for {fpath}.",
                )
        else:
            caller["executable"] = True
            caller["inactive_reason"] = None


def _collect_branch_rules_and_checks(
    client: Any,
    slug: str,
    default_branch: str,
    unknowns: list[dict[str, Any]],
    *,
    check_app_observations: set[CheckAppObservation] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    def observe_app(context: str, app_id: Any, source: str) -> None:
        if (check_app_observations is not None and type(app_id) is int and app_id > 0
                and not (TOKEN_LEAK_RE.search(context) or PATH_LEAK_RE.search(context))):
            check_app_observations.add((slug, default_branch, context, app_id, source))

    rules_res = client.get_branch_rules(slug, default_branch)
    rulesets_res = client.list_rulesets(slug)
    prot_res = client.get_branch_protection(slug, default_branch)

    effective_rules_list: list[dict[str, Any]] | None = None
    rules_status = "known"
    rules_reason: str | None = None
    if rules_res.ok and isinstance(rules_res.data, list):
        effective_rules_list = [r for r in rules_res.data if isinstance(r, dict)]
    else:
        rules_status = "unknown"
        rules_reason = rules_res.reason or "api_error"
        _add_unknown(unknowns, "branch_rules.effective_rules", rules_reason, rules_res.detail)

    ruleset_summaries: list[dict[str, Any]] = []
    rulesets_status = "known"
    if rulesets_res.ok and isinstance(rulesets_res.data, list):
        for rs in rulesets_res.data:
            if not isinstance(rs, dict):
                continue
            rs_id = rs.get("id")
            summary: dict[str, Any] = {
                "id": rs_id,
                "name": rs.get("name"),
                "target": rs.get("target"),
                "enforcement": rs.get("enforcement"),
                "source_type": rs.get("source_type"),
                "bypass_actor_count": "unknown",
            }
            if isinstance(rs_id, int):
                detail_res = client.get_ruleset(slug, rs_id)
                if detail_res.ok and isinstance(detail_res.data, dict):
                    bypass = detail_res.data.get("bypass_actors")
                    if isinstance(bypass, list):
                        summary["bypass_actor_count"] = len(bypass)
                    else:
                        summary["bypass_actor_count"] = "unknown"
                        _add_unknown(
                            unknowns,
                            f"branch_rules.rulesets.{rs_id}.bypass_actors",
                            "not_exposed_by_api",
                            "bypass_actors omitted from ruleset response.",
                        )
                    summary["conditions"] = detail_res.data.get("conditions")
                else:
                    _add_unknown(
                        unknowns,
                        f"branch_rules.rulesets.{rs_id}",
                        detail_res.reason or "api_error",
                        detail_res.detail,
                    )
            ruleset_summaries.append(summary)
    else:
        rulesets_status = "unknown"
        _add_unknown(
            unknowns,
            "branch_rules.rulesets",
            rulesets_res.reason or "api_error",
            rulesets_res.detail,
        )

    classic_protection: dict[str, Any]
    classic_contexts: list[str] = []
    classic_strict: bool | None = None
    classic_pr_configured = False
    classic_review_count: int | None = None
    classic_dismiss_stale: bool | None = None
    classic_thread_resolution: bool | None = None
    classic_deletion_blocked = False
    classic_non_fast_forward_blocked = False

    if prot_res.ok and isinstance(prot_res.data, dict):
        pdata = prot_res.data
        rsc = pdata.get("required_status_checks")
        if isinstance(rsc, dict):
            classic_strict = bool(rsc.get("strict"))
            for ctx in rsc.get("contexts") or []:
                if isinstance(ctx, str) and ctx:
                    classic_contexts.append(ctx)
            for chk in rsc.get("checks") or []:
                if isinstance(chk, dict) and isinstance(chk.get("context"), str) and chk["context"]:
                    classic_contexts.append(chk["context"])
                    observe_app(chk["context"], chk.get("app_id"), "classic_protection")
        pr_reviews = pdata.get("required_pull_request_reviews")
        if isinstance(pr_reviews, dict):
            classic_pr_configured = True
            raw_cnt = pr_reviews.get("required_approving_review_count")
            if isinstance(raw_cnt, int) and not isinstance(raw_cnt, bool):
                classic_review_count = raw_cnt
            else:
                classic_review_count = 0
            classic_dismiss_stale = bool(pr_reviews.get("dismiss_stale_reviews"))
        conv = pdata.get("required_conversation_resolution")
        if isinstance(conv, dict) and conv.get("enabled") is not None:
            classic_thread_resolution = bool(conv.get("enabled"))
        allow_del = pdata.get("allow_deletions")
        if isinstance(allow_del, dict):
            classic_deletion_blocked = allow_del.get("enabled") is False
        else:
            # Classic branch protection blocks branch deletion unless allow_deletions.enabled is true.
            classic_deletion_blocked = True
        allow_fp = pdata.get("allow_force_pushes")
        if isinstance(allow_fp, dict):
            classic_non_fast_forward_blocked = allow_fp.get("enabled") is False
        else:
            classic_non_fast_forward_blocked = True

        classic_protection = {
            "status": "known",
            "configured": True,
            "pull_request_reviews_configured": classic_pr_configured,
            "required_approving_review_count": classic_review_count if classic_pr_configured else 0,
            "dismiss_stale_reviews": classic_dismiss_stale if classic_pr_configured else False,
            "required_conversation_resolution": bool(classic_thread_resolution),
            "deletion_blocked": classic_deletion_blocked,
            "non_fast_forward_blocked": classic_non_fast_forward_blocked,
            "enforce_admins": bool((pdata.get("enforce_admins") or {}).get("enabled")),
        }
    elif prot_res.reason == "branch_not_protected":
        classic_protection = {"status": "known", "configured": False}
    else:
        classic_protection = {
            "status": "unknown",
            "reason": prot_res.reason or "api_error",
        }
        _add_unknown(
            unknowns,
            "branch_rules.classic_protection",
            prot_res.reason or "api_error",
            prot_res.detail,
        )

    effective_summary: dict[str, Any] = {}
    ruleset_contexts: list[str] = []
    ruleset_strict: bool | None = None
    ruleset_do_not_enforce_on_create: bool | None = None
    copilot_rule: dict[str, Any]
    both_sources_known = rules_status == "known" and classic_protection["status"] == "known"

    if effective_rules_list is not None:
        rule_types = sorted({str(r.get("type")) for r in effective_rules_list if r.get("type")})
        active_ruleset_ids = sorted(
            {r["ruleset_id"] for r in effective_rules_list if isinstance(r.get("ruleset_id"), int)}
        )
        pr_rules = [r for r in effective_rules_list if r.get("type") == "pull_request"]
        rsc_rules = [r for r in effective_rules_list if r.get("type") == "required_status_checks"]
        cop_rules = [r for r in effective_rules_list if r.get("type") == "copilot_code_review"]

        strict_vals: list[bool] = []
        dne_vals: list[bool] = []
        for rsc in rsc_rules:
            params = rsc.get("parameters") or {}
            if isinstance(params, dict):
                if params.get("strict_required_status_checks_policy") is not None:
                    strict_vals.append(bool(params.get("strict_required_status_checks_policy")))
                if params.get("do_not_enforce_on_create") is not None:
                    dne_vals.append(bool(params.get("do_not_enforce_on_create")))
                for item in params.get("required_status_checks") or []:
                    if isinstance(item, dict) and isinstance(item.get("context"), str) and item["context"]:
                        ruleset_contexts.append(item["context"])
                        observe_app(item["context"], item.get("integration_id"), "ruleset")
        if strict_vals:
            ruleset_strict = any(strict_vals)
        if dne_vals:
            ruleset_do_not_enforce_on_create = all(dne_vals)

        if both_sources_known:
            pr_params_list = [
                r.get("parameters") for r in pr_rules if isinstance(r.get("parameters"), dict)
            ]
            review_counts = [
                p["required_approving_review_count"]
                for p in pr_params_list
                if isinstance(p.get("required_approving_review_count"), int)
                and not isinstance(p.get("required_approving_review_count"), bool)
            ]
            if classic_pr_configured and classic_review_count is not None:
                review_counts.append(classic_review_count)

            dismiss_vals = [bool(p.get("dismiss_stale_reviews_on_push")) for p in pr_params_list]
            if classic_pr_configured and classic_dismiss_stale is not None:
                dismiss_vals.append(classic_dismiss_stale)

            thread_vals = [bool(p.get("required_review_thread_resolution")) for p in pr_params_list]
            if classic_thread_resolution is not None:
                thread_vals.append(classic_thread_resolution)

            merge_method_sets = [
                set(p["allowed_merge_methods"])
                for p in pr_params_list
                if isinstance(p.get("allowed_merge_methods"), list)
            ]
            effective_merge_methods: list[str] | None = None
            if merge_method_sets:
                common = set.intersection(*merge_method_sets)
                effective_merge_methods = sorted(str(m) for m in common)

            effective_summary = {
                "active_ruleset_ids": active_ruleset_ids,
                "rule_types": rule_types,
                "deletion_blocked": ("deletion" in rule_types) or classic_deletion_blocked,
                "non_fast_forward_blocked": (
                    ("non_fast_forward" in rule_types) or classic_non_fast_forward_blocked
                ),
                "pull_request_required": bool(pr_rules) or classic_pr_configured,
                "required_approving_review_count": max(review_counts) if review_counts else None,
                "dismiss_stale_reviews_on_push": any(dismiss_vals) if dismiss_vals else None,
                "required_review_thread_resolution": any(thread_vals) if thread_vals else None,
                "require_extra_approval_for_unattributed_changes": (
                    any(
                        bool(p.get("require_extra_approval_for_unattributed_changes"))
                        for p in pr_params_list
                    )
                    if pr_params_list
                    else None
                ),
                "allowed_merge_methods": effective_merge_methods,
            }

        if cop_rules:
            cop_params_list = [
                r.get("parameters") if isinstance(r.get("parameters"), dict) else {}
                for r in cop_rules
            ]
            copilot_rule = {
                "status": "known",
                "enabled": True,
                "review_on_push": any(bool(p.get("review_on_push")) for p in cop_params_list),
                "review_draft_pull_requests": any(
                    bool(p.get("review_draft_pull_requests")) for p in cop_params_list
                ),
            }
        else:
            copilot_rule = {
                "status": "known",
                "enabled": False,
                "review_on_push": None,
                "review_draft_pull_requests": None,
            }
    else:
        copilot_rule = {
            "status": "unknown",
            "reason": rules_reason or "api_error",
            "enabled": "unknown",
            "review_on_push": "unknown",
            "review_draft_pull_requests": "unknown",
        }

    if both_sources_known:
        all_contexts = sorted(set(ruleset_contexts) | set(classic_contexts))
        strict_policy = bool(ruleset_strict) or bool(classic_strict)
        required_checks = {
            "status": "known",
            "contexts": all_contexts,
            "strict_policy": strict_policy,
            "do_not_enforce_on_create": ruleset_do_not_enforce_on_create,
            "requires_review_gate": "mv2sa/review-gate" in all_contexts,
            "requires_pr_provenance": "mv2sa/pr-provenance" in all_contexts,
        }
        protected: Any = bool(effective_rules_list) or bool(classic_protection.get("configured"))
    else:
        reason = rules_reason or classic_protection.get("reason") or "api_error"
        required_checks = {
            "status": "unknown",
            "reason": reason,
            "contexts": "unknown",
            "strict_policy": "unknown",
            "do_not_enforce_on_create": "unknown",
            "requires_review_gate": "unknown",
            "requires_pr_provenance": "unknown",
        }
        protected = "unknown"

    branch_rules_known = both_sources_known and rulesets_status == "known"
    branch_rules_reason = (
        None
        if branch_rules_known
        else (
            rules_reason
            or (rulesets_res.reason if rulesets_status != "known" else None)
            or classic_protection.get("reason")
            or "api_error"
        )
    )
    branch_rules: dict[str, Any] = {
        "status": "known" if branch_rules_known else "unknown",
        "default_branch": default_branch,
        "protected": protected,
        "rulesets_status": rulesets_status,
        "rulesets": ruleset_summaries if rulesets_status == "known" else "unknown",
        "effective_rules": effective_summary if both_sources_known else "unknown",
        "classic_protection": classic_protection,
    }
    if branch_rules_reason is not None:
        branch_rules["reason"] = branch_rules_reason
    return branch_rules, required_checks, copilot_rule


def _caller_provenance_effective_enabled(caller: dict[str, Any]) -> Any:
    configured = caller["inputs"]["enable_provenance_gate"]["value"]
    executable = caller.get("executable", True)
    if configured is False:
        return False
    if executable is False:
        return False
    if configured == "unknown" or executable == "unknown":
        return "unknown"
    return True


def _provenance_caller_rank(caller: dict[str, Any]) -> tuple[int, int, int]:
    eff_en = _caller_provenance_effective_enabled(caller)
    eff_rank = 2 if eff_en is True else (1 if eff_en == "unknown" else 0)
    cfg = caller["inputs"]["enable_provenance_gate"]["value"]
    cfg_rank = 2 if cfg is True else (1 if cfg == "unknown" else 0)
    enf = caller["inputs"]["provenance_enforcement"]["value"]
    enf_rank = 2 if enf == "strict" else (1 if enf == "unknown" else 0)
    return (eff_rank, cfg_rank, enf_rank)


def _derive_provenance_section(
    intake_callers: list[dict[str, Any]],
    workflows_complete: bool,
    required_checks: dict[str, Any],
    unknowns: list[dict[str, Any]],
) -> dict[str, Any]:
    req_prov = required_checks.get("requires_pr_provenance")
    check_state = (
        "required" if req_prov is True else ("not_required" if req_prov is False else "unknown")
    )
    if not intake_callers:
        if not workflows_complete:
            return {
                "caller_count": 0,
                "configured_enabled": "unknown",
                "enabled": "unknown",
                "enforcement": "unknown",
                "scope": "unknown",
                "provenance_only": "unknown",
                "status_check": check_state,
                "effective_mode": "unknown",
            }
        if check_state == "required":
            effective = "required_without_emitter"
        elif check_state == "unknown":
            effective = "unknown"
        else:
            effective = "disabled"
        return {
            "caller_count": 0,
            "configured_enabled": False,
            "enabled": False,
            "enforcement": None,
            "scope": None,
            "provenance_only": False,
            "status_check": check_state,
            "effective_mode": effective,
        }

    primary = max(intake_callers, key=_provenance_caller_rank)
    inp = primary["inputs"]
    configured_enabled = inp["enable_provenance_gate"]["value"]
    enabled = _caller_provenance_effective_enabled(primary)
    enforcement = inp["provenance_enforcement"]["value"]
    scope = inp["provenance_scope"]["value"]
    prov_only = inp["provenance_only"]["value"]

    for field_key in ("enable_provenance_gate", "provenance_enforcement", "provenance_scope", "provenance_only"):
        if inp[field_key]["value"] == "unknown":
            _add_unknown(
                unknowns,
                f"provenance.{field_key}",
                inp[field_key].get("reason", "unknown"),
                inp[field_key].get("expression"),
            )

    if enabled is False and not workflows_complete:
        enabled = "unknown"

    if enabled == "unknown" or check_state == "unknown":
        effective = "unknown"
    elif enabled is False:
        effective = "required_without_emitter" if check_state == "required" else "disabled"
    elif enforcement == "unknown":
        effective = "unknown"
    elif enforcement == "advisory":
        effective = "advisory_required_check" if check_state == "required" else "advisory"
    elif enforcement == "strict":
        effective = "required" if check_state == "required" else "strict_unrequired"
    else:
        effective = "unknown"

    out: dict[str, Any] = {
        "caller_count": len(intake_callers),
        "caller_file": primary["caller_file"],
        "configured_enabled": configured_enabled,
        "executable": primary.get("executable", True),
        "enabled": enabled,
        "enforcement": enforcement if configured_enabled is not False else None,
        "scope": scope if configured_enabled is not False else None,
        "provenance_only": prov_only,
        "status_check": check_state,
        "effective_mode": effective,
    }
    if primary.get("inactive_reason"):
        out["inactive_reason"] = primary["inactive_reason"]
    return out


def _caller_review_gate_configured(caller: dict[str, Any]) -> Any:
    inp = caller["inputs"]
    prov_only = inp["provenance_only"]["value"]
    enable_gate = inp["enable_review_gate"]["value"]
    if prov_only is True:
        return False
    if prov_only == "unknown" or enable_gate == "unknown":
        return "unknown"
    return bool(enable_gate)


def _caller_review_gate_emitted(caller: dict[str, Any]) -> Any:
    configured = _caller_review_gate_configured(caller)
    executable = caller.get("executable", True)
    if configured is False:
        return False
    if executable is False:
        return False
    if configured == "unknown" or executable == "unknown":
        return "unknown"
    return True


def _review_gate_caller_rank(caller: dict[str, Any]) -> tuple[int, int]:
    emitted = _caller_review_gate_emitted(caller)
    em_rank = 2 if emitted is True else (1 if emitted == "unknown" else 0)
    cfg = _caller_review_gate_configured(caller)
    cfg_rank = 2 if cfg is True else (1 if cfg == "unknown" else 0)
    return (em_rank, cfg_rank)


def _derive_review_gate_section(
    intake_callers: list[dict[str, Any]],
    workflows_complete: bool,
    required_checks: dict[str, Any],
    unknowns: list[dict[str, Any]],
) -> dict[str, Any]:
    req_gate = required_checks.get("requires_review_gate")
    check_state = (
        "required" if req_gate is True else ("not_required" if req_gate is False else "unknown")
    )
    if not intake_callers:
        if not workflows_complete:
            return {
                "configured_emitted": "unknown",
                "emitted": "unknown",
                "status_check": check_state,
                "effective_mode": "unknown",
                "review_bot_login": "unknown",
            }
        if check_state == "required":
            effective = "required_without_emitter"
        elif check_state == "unknown":
            effective = "unknown"
        else:
            effective = "disabled"
        return {
            "configured_emitted": False,
            "emitted": False,
            "status_check": check_state,
            "effective_mode": effective,
            "review_bot_login": None,
        }

    primary = max(intake_callers, key=_review_gate_caller_rank)
    inp = primary["inputs"]
    configured_emitted = _caller_review_gate_configured(primary)
    emitted = _caller_review_gate_emitted(primary)
    bot_login = inp["review_bot_login"]["value"]

    for field_key in ("enable_review_gate", "provenance_only", "review_bot_login"):
        if inp[field_key]["value"] == "unknown":
            _add_unknown(
                unknowns,
                f"reviewers.review_gate.{field_key}",
                inp[field_key].get("reason", "unknown"),
                inp[field_key].get("expression"),
            )

    if emitted is False and not workflows_complete:
        emitted = "unknown"

    if emitted == "unknown" or check_state == "unknown":
        effective = "unknown"
    elif emitted is False:
        effective = "required_without_emitter" if check_state == "required" else "disabled"
    elif check_state == "required":
        effective = "required"
    else:
        effective = "advisory"

    out: dict[str, Any] = {
        "caller_file": primary["caller_file"],
        "configured_emitted": configured_emitted,
        "executable": primary.get("executable", True),
        "emitted": emitted,
        "status_check": check_state,
        "effective_mode": effective,
        "review_bot_login": bot_login if bot_login else None,
    }
    if primary.get("inactive_reason"):
        out["inactive_reason"] = primary["inactive_reason"]
    return out


def _inspect_repo_files(
    client: Any,
    slug: str,
    default_branch: str,
    unknowns: list[dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, Any]]:
    dot_github_res = client.list_directory(slug, ".github", default_branch)
    root_res = client.list_directory(slug, "", default_branch)

    dot_names: dict[str, str] = {}
    dot_status = "known"
    if dot_github_res.ok and isinstance(dot_github_res.data, list):
        for item in dot_github_res.data:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                dot_names[item["name"]] = str(item.get("type") or "")
    elif dot_github_res.reason == "not_found":
        dot_names = {}
    else:
        dot_status = "unknown"
        _add_unknown(
            unknowns,
            "repo_files.dot_github",
            dot_github_res.reason or "api_error",
            dot_github_res.detail,
        )

    root_names: set[str] = set()
    root_status = "known"
    if root_res.ok and isinstance(root_res.data, list):
        for item in root_res.data:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                root_names.add(item["name"])
    elif root_res.reason == "not_found":
        root_names = set()
    else:
        root_status = "unknown"
        _add_unknown(unknowns, "repo_files.root", root_res.reason or "api_error", root_res.detail)

    copilot_files = {
        "has_copilot_instructions": (
            "copilot-instructions.md" in dot_names if dot_status == "known" else "unknown"
        ),
        "has_instructions_dir": (
            dot_names.get("instructions") == "dir" if dot_status == "known" else "unknown"
        ),
    }

    vendor_files: list[str] = []
    if dot_status == "known" and "local-merge-policy.json" in dot_names:
        vendor_files.append(".github/local-merge-policy.json")
    if root_status == "known":
        for fname in VENDOR_ROOT_FILES:
            if fname in root_names:
                vendor_files.append(fname)

    vendor_info = {
        "config_files_status": "known" if (dot_status == "known" and root_status == "known") else "unknown",
        "config_files": sorted(vendor_files),
        "app_installations": {
            "status": "unknown",
            "reason": "requires_github_app_auth",
        },
    }
    _add_unknown(
        unknowns,
        "reviewers.vendor_app_installations",
        "requires_github_app_auth",
        "Third-party GitHub App installations cannot be enumerated with a user token.",
    )
    return copilot_files, vendor_info


def _collect_actions_permissions(
    client: Any,
    slug: str,
    unknowns: list[dict[str, Any]],
) -> dict[str, Any]:
    perm_res = client.get_actions_permissions(slug)
    wf_perm_res = client.get_actions_workflow_permissions(slug)

    out: dict[str, Any] = {
        "pull_request_target_event_policy": {
            "status": "unknown",
            "reason": "not_exposed_by_api",
        }
    }
    _add_unknown(
        unknowns,
        "workflows.actions_permissions.pull_request_target_event_policy",
        "not_exposed_by_api",
        "Per-workflow pull_request_target event policy is not exposed by the REST API.",
    )

    if perm_res.ok and isinstance(perm_res.data, dict):
        out["status"] = "known"
        out["enabled"] = perm_res.data.get("enabled")
        out["allowed_actions"] = perm_res.data.get("allowed_actions")
        out["sha_pinning_required"] = perm_res.data.get("sha_pinning_required")
    else:
        out["status"] = "unknown"
        out["enabled"] = "unknown"
        out["reason"] = perm_res.reason or "api_error"
        _add_unknown(
            unknowns,
            "workflows.actions_permissions",
            perm_res.reason or "api_error",
            perm_res.detail,
        )

    if wf_perm_res.ok and isinstance(wf_perm_res.data, dict):
        out["default_workflow_permissions"] = wf_perm_res.data.get("default_workflow_permissions")
        out["can_approve_pull_request_reviews"] = wf_perm_res.data.get(
            "can_approve_pull_request_reviews"
        )
    else:
        out["default_workflow_permissions"] = "unknown"
        out["can_approve_pull_request_reviews"] = "unknown"
        _add_unknown(
            unknowns,
            "workflows.actions_workflow_permissions",
            wf_perm_res.reason or "api_error",
            wf_perm_res.detail,
        )
    return out


def _collect_repo_review_vars(
    client: Any,
    slug: str,
    unknowns: list[dict[str, Any]],
) -> dict[str, Any]:
    res = client.list_actions_variables(slug)
    if not res.ok or not isinstance(res.data, list):
        _add_unknown(unknowns, "reviewers.repo_variables", res.reason or "api_error", res.detail)
        return {"status": "unknown", "reason": res.reason or "api_error"}

    raw_vars: dict[str, str] = {}
    for item in res.data:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            name = item["name"]
            if name in REPO_REVIEW_VAR_NAMES:
                raw_vars[name] = str(item.get("value") or "")

    policy_summary: dict[str, Any] | None = None
    if "REVIEW_POLICY" in raw_vars and raw_vars["REVIEW_POLICY"].strip():
        try:
            parsed = json.loads(raw_vars["REVIEW_POLICY"])
        except json.JSONDecodeError:
            policy_summary = {"status": "unknown", "reason": "parse_error"}
            _add_unknown(unknowns, "reviewers.review_policy_var", "parse_error", "Invalid REVIEW_POLICY JSON")
        else:
            if isinstance(parsed, dict):
                weights = parsed.get("weights") if isinstance(parsed.get("weights"), dict) else {}
                policy_summary = {
                    "status": "known",
                    "enabled": parsed.get("enabled") is True,
                    "start": parsed.get("start"),
                    "frontier": parsed.get("frontier") is True,
                    "weighted_reviewers": sorted(
                        str(k)
                        for k, v in weights.items()
                        if isinstance(v, (int, float))
                        and not isinstance(v, bool)
                        and math.isfinite(v)
                        and v > 0
                    ),
                }
            else:
                policy_summary = {"status": "unknown", "reason": "parse_error"}
                _add_unknown(
                    unknowns,
                    "reviewers.review_policy_var",
                    "parse_error",
                    "REVIEW_POLICY JSON must be an object",
                )

    return {
        "status": "known",
        "pr_review_models": raw_vars.get("PR_REVIEW_MODELS") or None,
        "pr_review_delta_models": raw_vars.get("PR_REVIEW_DELTA_MODELS") or None,
        "review_pilot_pr": raw_vars.get("REVIEW_PILOT_PR") or None,
        "review_policy": policy_summary,
    }


def _evaluate_central_eligibility(
    slug: str,
    is_private: bool,
    is_archived: bool,
    is_fork: bool,
    central_config: dict[str, Any],
    unknowns: list[dict[str, Any]],
) -> dict[str, Any]:
    if is_archived or is_fork:
        return {
            "policy_eligible": False,
            "ineligible_reason": "archived_or_fork",
            "app_installed": "unknown",
            "effective_mode": "disabled",
        }
    if central_config["variables_status"] != "known":
        return {
            "policy_eligible": "unknown",
            "app_installed": "unknown",
            "effective_mode": "unknown",
        }
    if central_config["workflow_ready"] is False:
        return {
            "policy_eligible": False,
            "ineligible_reason": "central_workflow_disabled",
            "app_installed": "unknown",
            "effective_mode": "disabled",
        }
    if is_private and central_config["allow_private_repos"] is not True:
        return {
            "policy_eligible": False,
            "ineligible_reason": "private_repo_excluded",
            "app_installed": "unknown",
            "effective_mode": "disabled",
        }
    slug_low = slug.lower()
    allow = central_config["allow_repos"] if isinstance(central_config["allow_repos"], list) else []
    exclude = central_config["exclude_repos"] if isinstance(central_config["exclude_repos"], list) else []
    if allow and slug_low not in allow:
        return {
            "policy_eligible": False,
            "ineligible_reason": "not_in_allowlist",
            "app_installed": "unknown",
            "effective_mode": "disabled",
        }
    if slug_low in exclude:
        return {
            "policy_eligible": False,
            "ineligible_reason": "in_excludelist",
            "app_installed": "unknown",
            "effective_mode": "disabled",
        }
    if central_config["workflow_ready"] == "unknown":
        _add_unknown(
            unknowns,
            "reviewers.central_review.workflow_ready",
            "unknown",
            "Central review readiness could not be verified (secret metadata inaccessible).",
        )
        return {
            "policy_eligible": "unknown",
            "app_installed": "unknown",
            "effective_mode": "unknown",
        }

    _add_unknown(
        unknowns,
        "reviewers.central_review.app_installed",
        "requires_github_app_auth",
        "Cannot verify whether the central review GitHub App is installed on this repository.",
    )
    return {
        "policy_eligible": True,
        "app_installed": "unknown",
        "effective_mode": "unknown",
    }


def inventory_repository(
    client: Any,
    repo_meta: dict[str, Any],
    owner: str,
    source_head_sha: str | None,
    central_config: dict[str, Any],
    workflow_info: dict[str, Any] | None = None,
    *,
    check_app_observations: set[CheckAppObservation] | None = None,
) -> dict[str, Any]:
    slug = str(repo_meta.get("full_name") or f"{owner}/{repo_meta.get('name', '')}")
    default_branch = str(repo_meta.get("default_branch") or "main")
    is_private = bool(repo_meta.get("private"))
    is_archived = bool(repo_meta.get("archived"))
    is_fork = bool(repo_meta.get("fork"))
    visibility = str(repo_meta.get("visibility") or ("private" if is_private else "public")).lower()
    is_owner_dot_github = slug.lower() == f"{owner}/.github".lower()

    unknowns: list[dict[str, Any]] = []
    if workflow_info is None:
        workflow_info = _inspect_workflows(client, slug, default_branch, owner, source_head_sha, unknowns)
    else:
        unknowns.extend(workflow_info.get("unknowns", []))
    workflows_complete = bool(workflow_info.get("complete"))

    participation_signals: list[str] = []
    if is_owner_dot_github:
        participation_signals.append("owner_dot_github")
    for caller in workflow_info["reusable_callers"]:
        sig = f"reusable_workflow:{caller['target_workflow']}"
        if sig not in participation_signals:
            participation_signals.append(sig)
    allow_list = central_config.get("allow_repos") if isinstance(central_config.get("allow_repos"), list) else []
    if slug.lower() in allow_list:
        participation_signals.append("central_review_allowlist")

    if is_archived or is_fork:
        participating: Any = False
    elif participation_signals:
        participating = True
    elif not workflows_complete:
        participating = "unknown"
    else:
        participating = False

    branch_rules, required_checks, copilot_rule = _collect_branch_rules_and_checks(
        client, slug, default_branch, unknowns, check_app_observations=check_app_observations
    )
    copilot_files, vendor_info = _inspect_repo_files(client, slug, default_branch, unknowns)
    actions_perms = _collect_actions_permissions(client, slug, unknowns)
    wf_states_status, wf_states = _collect_workflow_states(client, slug, unknowns)
    repo_review_vars = _collect_repo_review_vars(client, slug, unknowns)

    actions_enabled = actions_perms.get("enabled", "unknown")
    _annotate_caller_activation(
        workflow_info["reusable_callers"],
        actions_enabled,
        wf_states_status,
        wf_states,
        unknowns,
        record_unknowns=False,
    )
    _annotate_caller_activation(
        workflow_info["intake_callers"], actions_enabled, wf_states_status, wf_states, unknowns
    )
    _annotate_caller_activation(
        workflow_info["review_callers"], actions_enabled, wf_states_status, wf_states, unknowns
    )

    _add_unknown(
        unknowns,
        "copilot.account_allowance",
        "not_exposed_by_api",
        "Copilot review quota/allowance is not exposed by the GitHub REST API.",
    )

    provenance = _derive_provenance_section(
        workflow_info["intake_callers"], workflows_complete, required_checks, unknowns
    )
    review_gate = _derive_review_gate_section(
        workflow_info["intake_callers"], workflows_complete, required_checks, unknowns
    )
    central_rel = _evaluate_central_eligibility(
        slug, is_private, is_archived, is_fork, central_config, unknowns
    )

    # Exclude central-pr-review.yml only inside <owner>/.github where it is the central dispatcher.
    per_repo_callers = [
        c
        for c in workflow_info["review_callers"]
        if not (is_owner_dot_github and c["caller_file"] == ".github/workflows/central-pr-review.yml")
    ]
    for caller in per_repo_callers:
        if caller["inputs"]["rotate"]["value"] == "unknown":
            _add_unknown(
                unknowns,
                "reviewers.per_repo_review.rotate",
                caller["inputs"]["rotate"].get("reason", "unknown"),
                caller["inputs"]["rotate"].get("expression"),
            )

    active_review_callers = [c for c in per_repo_callers if c.get("executable") is True]
    unknown_review_callers = [c for c in per_repo_callers if c.get("executable") == "unknown"]

    if active_review_callers:
        if any(c["inputs"]["rotate"]["value"] is True for c in active_review_callers):
            per_repo_mode = "rotation_caller"
        elif any(c["inputs"]["rotate"]["value"] == "unknown" for c in active_review_callers) or not workflows_complete:
            per_repo_mode = "unknown"
        else:
            per_repo_mode = "manual_caller"
    elif unknown_review_callers or not workflows_complete:
        per_repo_mode = "unknown"
    else:
        per_repo_mode = "disabled"

    active_watchers: list[str] = []
    watcher_unknown = False
    for wname in workflow_info.get("enabled_watcher_workflows", []):
        wpath = f".github/workflows/{wname}"
        wstate = wf_states.get(wpath) if wf_states_status == "known" else None
        if actions_enabled is False or (wstate is not None and wstate != "active"):
            continue
        if actions_enabled == "unknown" or wf_states_status != "known" or wstate is None:
            watcher_unknown = True
        else:
            active_watchers.append(wname)

    if active_watchers:
        per_repo_mode = (
            f"{per_repo_mode}+copilot_watcher" if per_repo_mode != "disabled" else "copilot_watcher"
        )
    elif watcher_unknown and per_repo_mode == "disabled":
        per_repo_mode = "unknown"

    pin_statuses = [c["pin_status"] for c in workflow_info["reusable_callers"]]
    if "unpinned" in pin_statuses:
        overall_pin_status = "unpinned"
    elif "stale" in pin_statuses:
        overall_pin_status = "stale"
    elif "unknown" in pin_statuses or not workflows_complete:
        overall_pin_status = "unknown"
    elif not pin_statuses:
        overall_pin_status = "none"
    elif all(s == "local" for s in pin_statuses):
        overall_pin_status = "local"
    else:
        overall_pin_status = "current"

    return {
        "repo": slug,
        "visibility": visibility,
        "is_archived": is_archived,
        "is_fork": is_fork,
        "default_branch": default_branch,
        "participation": {
            "participating": participating,
            "signals": sorted(participation_signals),
        },
        "branch_rules": branch_rules,
        "required_checks": required_checks,
        "copilot": {
            "ruleset_rule": copilot_rule,
            "instructions_files": copilot_files,
            "account_allowance": {
                "status": "unknown",
                "reason": "not_exposed_by_api",
            },
        },
        "workflows": {
            "files_status": workflow_info["files_status"],
            "complete": workflows_complete,
            "activation_states_status": wf_states_status,
            "workflow_files": workflow_info["workflow_files"],
            "parse_errors": workflow_info["parse_errors"],
            "pin_summary": overall_pin_status,
            "reusable_callers": workflow_info["reusable_callers"],
            "step_actions_total": workflow_info["step_actions_total"],
            "step_actions_unpinned": workflow_info["step_actions_unpinned"],
            "actions_permissions": actions_perms,
        },
        "provenance": provenance,
        "reviewers": {
            "review_gate": review_gate,
            "per_repo_review": {
                "mode": per_repo_mode,
                "callers": per_repo_callers,
                "watcher_workflows": workflow_info["watcher_workflows"],
                "active_watcher_workflows": active_watchers,
                "variables": repo_review_vars,
            },
            "central_review": central_rel,
            "vendor_configs": vendor_info,
        },
        "unknowns": unknowns,
    }


def _is_confirmed_public(meta: dict[str, Any]) -> bool:
    """Fail-closed check that repository metadata positively confirms public visibility."""
    if not isinstance(meta, dict):
        return False
    if meta.get("private") is not False:
        return False
    vis = meta.get("visibility")
    if vis is not None and str(vis).strip().lower() != "public":
        return False
    return True


def _redact_non_public_central_filters(
    central_config: dict[str, Any],
    public_slugs: set[str],
) -> None:
    """Prevent private or unconfirmed repo names in CENTRAL_REVIEW_REPOS / EXCLUDE_REPOS
    from leaking into --scope public-participating output."""
    redacted_count = 0
    for key in ("allow_repos", "exclude_repos"):
        entries = central_config.get(key)
        if isinstance(entries, list):
            kept = [s for s in entries if s.lower() in public_slugs]
            redacted_count += len(entries) - len(kept)
            central_config[key] = kept
    if redacted_count:
        central_config["non_public_filter_entries_redacted"] = redacted_count


def collect_inventory(
    client: Any,
    owner: str = DEFAULT_OWNER,
    repos: list[str] | None = None,
    scope: str = "participating",
    generated_at: str | None = None,
) -> dict[str, Any]:
    central_config, source_head_sha = collect_central_review_config(client, owner)
    records: list[dict[str, Any]] = []
    check_app_observations: set[CheckAppObservation] = set()
    skipped_counts = {
        "archived": 0,
        "fork": 0,
        "private_filtered": 0,
        "non_participating": 0,
        "workflow_inspection_unknown": 0,
    }
    discovery_unknowns: list[dict[str, Any]] = []
    public_slugs: set[str] = set()

    if repos:
        for slug in repos:
            meta_res = client.get_repo(slug)
            if not meta_res.ok or not isinstance(meta_res.data, dict):
                if scope == "public-participating":
                    _add_unknown(discovery_unknowns, "repo.explicit_lookup", meta_res.reason or "api_error")
                else:
                    _add_unknown(discovery_unknowns, f"repo.{slug}", meta_res.reason or "api_error", meta_res.detail)
                continue
            meta = meta_res.data
            if scope == "public-participating" and not _is_confirmed_public(meta):
                skipped_counts["private_filtered"] += 1
                continue
            if _is_confirmed_public(meta):
                public_slugs.add(str(meta.get("full_name") or slug).lower())
            records.append(
                inventory_repository(
                    client, meta, owner, source_head_sha, central_config,
                    check_app_observations=check_app_observations,
                )
            )
    else:
        list_res = client.list_owner_repos(owner)
        for w in list_res.warnings:
            if scope == "public-participating" and w.get("field") == "owner_repos.private_enumeration":
                continue
            discovery_unknowns.append(w)
        if not list_res.ok or not isinstance(list_res.data, list):
            _add_unknown(discovery_unknowns, "owner_repos", list_res.reason or "api_error", list_res.detail)
            candidates: list[dict[str, Any]] = []
        else:
            candidates = sorted(
                (r for r in list_res.data if isinstance(r, dict)),
                key=lambda r: str(r.get("full_name") or r.get("name") or "").lower(),
            )

        public_slugs = {
            str(r.get("full_name") or f"{owner}/{r.get('name', '')}").lower()
            for r in candidates
            if _is_confirmed_public(r)
        }
        allow_list = central_config.get("allow_repos") if isinstance(central_config.get("allow_repos"), list) else []

        if scope in ("participating", "public-participating"):
            if central_config["workflow_ready"] is not False and not allow_list:
                _add_unknown(
                    discovery_unknowns,
                    "participation.central_app_only_repos",
                    "requires_github_app_auth",
                    "Zero-workflow repos covered only by the central GitHub App cannot be discovered with a user token.",
                )

        for meta in candidates:
            if meta.get("archived"):
                skipped_counts["archived"] += 1
                continue
            if meta.get("fork"):
                skipped_counts["fork"] += 1
                continue
            if scope == "public-participating" and not _is_confirmed_public(meta):
                skipped_counts["private_filtered"] += 1
                continue

            slug = str(meta.get("full_name") or f"{owner}/{meta.get('name', '')}")
            default_branch = str(meta.get("default_branch") or "main")
            temp_unknowns: list[dict[str, Any]] = []
            wf_info = _inspect_workflows(client, slug, default_branch, owner, source_head_sha, temp_unknowns)
            is_participating = (
                slug.lower() == f"{owner}/.github".lower()
                or bool(wf_info["reusable_callers"])
                or slug.lower() in allow_list
            )
            if scope in ("participating", "public-participating") and not is_participating:
                if not wf_info["complete"]:
                    skipped_counts["workflow_inspection_unknown"] += 1
                    for u in temp_unknowns:
                        _add_unknown(
                            discovery_unknowns,
                            f"discovery.{slug}.{u['field']}",
                            u["reason"],
                            u.get("detail"),
                        )
                else:
                    skipped_counts["non_participating"] += 1
                continue
            records.append(
                inventory_repository(
                    client,
                    meta,
                    owner,
                    source_head_sha,
                    central_config,
                    workflow_info=wf_info,
                    check_app_observations=check_app_observations,
                )
            )

    if scope == "public-participating":
        _redact_non_public_central_filters(central_config, public_slugs)

    records.sort(key=lambda r: r["repo"].lower())
    summary = {
        "repositories_inventoried": len(records),
        "participating_count": sum(1 for r in records if r["participation"]["participating"] is True),
        "public_count": sum(1 for r in records if r["visibility"] == "public"),
        "private_count": sum(1 for r in records if r["visibility"] == "private"),
        "branch_rules_unknown_count": sum(1 for r in records if r["branch_rules"]["status"] == "unknown"),
        "unprotected_known_count": sum(1 for r in records if r["branch_rules"]["protected"] is False),
        "stale_or_unpinned_workflow_repos": sum(
            1 for r in records if r["workflows"]["pin_summary"] in ("stale", "unpinned")
        ),
        "total_unknown_entries": sum(len(r["unknowns"]) for r in records)
        + len(central_config["unknowns"])
        + len(discovery_unknowns),
        "skipped": skipped_counts,
    }

    inventory = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": generated_at
        or datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "owner": owner,
        "scope": scope,
        "selection": "explicit" if repos else "discovery",
        "central_review": central_config,
        "summary": summary,
        "repositories": records,
        "discovery_unknowns": discovery_unknowns,
    }
    # Keep capture metadata out of the per-repository policy records and their digests.
    if check_app_observations:
        inventory["required_check_app_observations"] = [
            {"repo": repo, "base_ref": base_ref, "context": context, "app_id": app_id, "source": source}
            for repo, base_ref, context, app_id, source in sorted(check_app_observations)
        ]
    return inventory


def _fmt_copilot(repo: dict[str, Any]) -> str:
    rule = repo["copilot"]["ruleset_rule"]
    if rule["status"] != "known":
        return f"unknown ({rule.get('reason', 'unknown')})"
    if not rule["enabled"]:
        state = "off"
    else:
        flags = [
            "push:on" if rule["review_on_push"] else "push:off",
            "draft:on" if rule["review_draft_pull_requests"] else "draft:off",
        ]
        state = f"on ({', '.join(flags)})"
    if repo["copilot"]["instructions_files"]["has_copilot_instructions"] is True:
        state += " +instr"
    return state


def _fmt_checks(repo: dict[str, Any]) -> str:
    rc = repo["required_checks"]
    if rc["status"] != "known":
        return f"unknown ({rc.get('reason', 'unknown')})"
    if not rc["contexts"]:
        return "none"
    return ", ".join(rc["contexts"])


def _fmt_rules(repo: dict[str, Any]) -> str:
    br = repo["branch_rules"]
    if br["status"] != "known":
        return f"unknown ({br.get('reason') or 'unknown'})"
    if not br["protected"]:
        return "none"
    parts: list[str] = []
    eff = br.get("effective_rules")
    active_ids = set(eff.get("active_ruleset_ids") or []) if isinstance(eff, dict) else set()
    rule_types = list(eff.get("rule_types") or []) if isinstance(eff, dict) else []
    if active_ids and isinstance(br["rulesets"], list):
        for rs in br["rulesets"]:
            if isinstance(rs, dict) and rs.get("id") in active_ids and rs.get("name"):
                parts.append(str(rs["name"]))
    elif rule_types:
        parts.append("ruleset(id=unknown)")
    if br["classic_protection"].get("configured") is True:
        parts.append("classic")
    return ", ".join(parts) if parts else "active"


def _fmt_pins(repo: dict[str, Any]) -> str:
    callers = repo["workflows"]["reusable_callers"]
    if not callers:
        return "unknown" if not repo["workflows"].get("complete", True) else "none"
    parts = []
    for c in callers:
        short = c["ref"][:8] if c["ref_kind"] == "sha" and c["ref"] else (c["ref"] or "local")
        parts.append(f"{c['target_workflow']}@{short} ({c['pin_status']})")
    if not repo["workflows"].get("complete", True):
        parts.append("partial (parse/read error)")
    return "; ".join(parts)


def _fmt_reviewers(repo: dict[str, Any]) -> str:
    parts = [f"gate:{repo['reviewers']['review_gate']['effective_mode']}"]
    per_repo = repo["reviewers"]["per_repo_review"]["mode"]
    if per_repo != "disabled":
        parts.append(f"local:{per_repo}")
    central = repo["reviewers"]["central_review"]
    if central["policy_eligible"] is True:
        parts.append("central:eligible(install=unknown)")
    elif central["policy_eligible"] is False:
        parts.append(f"central:off({central.get('ineligible_reason', 'excluded')})")
    else:
        parts.append("central:unknown")
    return ", ".join(parts)


def format_markdown(inventory: dict[str, Any]) -> str:
    central = inventory["central_review"]
    summary = inventory["summary"]
    lines = [
        f"# Repository Rules Inventory (`@{inventory['owner']}`)",
        "",
        f"- **Generated:** `{inventory['generated_at']}` | **Scope:** `{inventory['scope']}` | **`.github` HEAD:** `{str(central['head_sha'])[:12]}`",
        f"- **Repositories:** {summary['repositories_inventoried']} inventoried "
        f"({summary['public_count']} public, {summary['private_count']} private; "
        f"{summary['unprotected_known_count']} known unprotected, "
        f"{summary['branch_rules_unknown_count']} with unknown branch rules, "
        f"{summary['stale_or_unpinned_workflow_repos']} with stale/unpinned workflow refs)",
        f"- **Central review (`{central['source_repo']}`):** ready=`{central['workflow_ready']}`, "
        f"allow_private=`{central['allow_private_repos']}`, "
        f"benchmark_pct=`{central['benchmark_pct']}`, "
        f"app_installations=`unknown ({central['app_installations']['reason']})`",
        "",
        "| Repository | Vis | Branch | Branch rules | Required checks | Copilot | Pinned workflows | Provenance | Reviewers | Unknowns |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]

    for repo in inventory["repositories"]:
        prov = repo["provenance"]
        prov_str = prov["effective_mode"]
        if prov["scope"] and prov["enabled"] is True:
            prov_str = f"{prov_str} ({prov['scope']})"
        row = [
            f"`{repo['repo']}`",
            repo["visibility"],
            f"`{repo['default_branch']}`",
            _fmt_rules(repo),
            _fmt_checks(repo),
            _fmt_copilot(repo),
            _fmt_pins(repo),
            prov_str,
            _fmt_reviewers(repo),
            str(len(repo["unknowns"])),
        ]
        lines.append("| " + " | ".join(cell.replace("|", "\\|") for cell in row) + " |")

    reason_counts: dict[tuple[str, str], int] = {}
    for u in central.get("unknowns", []):
        key = (u["field"], u["reason"])
        reason_counts[key] = reason_counts.get(key, 0) + 1
    for u in inventory.get("discovery_unknowns", []):
        key = (u["field"], u["reason"])
        reason_counts[key] = reason_counts.get(key, 0) + 1
    for repo in inventory["repositories"]:
        for u in repo.get("unknowns", []):
            key = (u["field"], u["reason"])
            reason_counts[key] = reason_counts.get(key, 0) + 1

    if reason_counts:
        lines.extend(["", "## Unknown / inaccessible settings", ""])
        for (field, reason), count in sorted(reason_counts.items()):
            lines.append(f"- `{field}`: `{reason}` ({count})")

    return "\n".join(lines) + "\n"


def _validate_args(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    if not OWNER_RE.fullmatch(args.owner):
        parser.error(f"Invalid --owner '{args.owner}'")
    for slug in args.repo:
        if not REPO_SLUG_RE.fullmatch(slug) or slug.endswith(("/.", "/..")):
            parser.error(f"Invalid --repo '{slug}': expected <owner>/<repo>")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner", default=DEFAULT_OWNER, help=f"GitHub owner/org (default: {DEFAULT_OWNER})")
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
        help="Visibility/participation scope (default: participating)",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Output format (default: json)",
    )
    parser.add_argument(
        "--stdin-snapshot",
        action="store_true",
        help="Read offline raw API snapshot JSON from stdin instead of calling gh api",
    )
    args = parser.parse_args(argv)
    _validate_args(args, parser)

    if args.stdin_snapshot:
        snapshot = json.loads(sys.stdin.read())
        client: Any = SnapshotClient(snapshot)
    else:
        client = GhApiClient()

    inventory = collect_inventory(
        client,
        owner=args.owner,
        repos=args.repo or None,
        scope=args.scope,
    )
    rendered = (
        format_markdown(inventory)
        if args.format == "markdown"
        else json.dumps(inventory, indent=2, sort_keys=True) + "\n"
    )
    sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
